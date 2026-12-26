#!/usr/bin/env bash
# Install the latest enclos release on an Apple silicon Mac, or on Linux on
# x86_64 or arm64:
#
#   curl -fsSL https://enclos.dev/install.sh | bash
#
# The entry point is the last line, so a download cut short installs nothing.
set -euo pipefail

readonly repository="https://github.com/victorbonnet/enclos"
# Below this, enclos refuses to start a session (`enclos doctor` says why).
readonly systemd_needed=254

# Set by main for this host: the release archive, what to call the host, and
# the command that prints a file's SHA-256 as `shasum -a 256` does.
asset=""
host_name=""
sha256=()
temp_dir=""
staging_dir=""

usage() {
  cat <<'HELP'
Install the latest enclos release on an Apple silicon Mac running macOS 15 or
later, or on Linux on x86_64 or arm64 (aarch64). Linux needs systemd 254 or
later to run sandboxes; the installer warns on an older one.

Usage: install.sh [--prefix PATH]

  --prefix PATH  Install into PATH/bin (default: $HOME/.local).
  --help         Show this help.

Through a pipe: curl -fsSL https://enclos.dev/install.sh | bash -s -- --prefix PATH

The installer needs curl, tar, and shasum on macOS or sha256sum on Linux. It
never uses sudo, edits shell startup files or creates sandboxes. To build from
source instead, see
https://github.com/victorbonnet/enclos/blob/main/docs/getting-started.md
HELP
}

fail() {
  printf 'enclos installer: %s\n' "$*" >&2
  exit 1
}

warn() {
  printf '\nWarning: %s\n' "$*" >&2
}

# Removes what the installer created; one failure does not stop the other.
cleanup() {
  if [ -n "$staging_dir" ]; then rm -rf -- "$staging_dir" || true; fi
  if [ -n "$temp_dir" ]; then rm -rf -- "$temp_dir" || true; fi
}

need() {
  command -v "$1" >/dev/null 2>&1 || fail "$1 is required."
}

# What to tell the user of this host's systemd, if anything: enclos runs each
# session in a systemd scope and refuses to start one below systemd 254. The
# version is read as enclos reads it, from the first line of
# `systemd-run --version`, such as `systemd 255 (255.4-1ubuntu8)`.
systemd_warning() {
  local said first name="" version="" major
  said=$(systemd-run --version 2>/dev/null) || said=""
  first=${said%%$'\n'*}
  read -r name version _ <<< "$first" || true
  major=${version%%[!0-9]*}
  if [ "$name" != systemd ] || [ -z "$major" ]; then
    printf 'Cannot tell the systemd version here (systemd-run --version). enclos needs systemd %s or later to start a session; enclos doctor says what it finds.\n' "$systemd_needed"
  elif [ "$major" -lt "$systemd_needed" ]; then
    printf 'enclos needs systemd %s or later; this host has %s, so enclos installs but refuses to start a session here. Debian 12 ships 252: Debian 13 or Ubuntu 24.04 work.\n' "$systemd_needed" "$major"
  fi
}

# HTTPS only, including redirects, with bounded connection and transfer times.
fetch() {
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --fail --silent --show-error --location \
    --connect-timeout 15 --max-time 180 "$@"
}

# GitHub redirects /releases/latest to the newest published release that is
# neither a draft nor a prerelease, or to /releases when there is none.
latest_tag() {
  local url tag
  url=$(fetch --output /dev/null --write-out '%{url_effective}' "$repository/releases/latest") \
    || fail "Could not get the latest release from $repository/releases (see the error above)."
  case "$url" in
    "$repository/releases/tag/"*) tag=${url#"$repository/releases/tag/"} ;;
    "$repository/releases" | "$repository/releases/") \
      fail "enclos has no published release yet. Watch $repository/releases, or build from source: $repository/blob/main/docs/getting-started.md" ;;
    *) fail "GitHub did not name a release ($url)." ;;
  esac
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Unexpected release tag: $tag"
  printf '%s\n' "$tag"
}

# Detect leftover artifacts from a previous or interrupted installation in the
# target bin directory before creating any files. It runs in a subshell so it
# can set its own matching options: a shell started with SHELLOPTS, BASHOPTS
# or GLOBIGNORE in its environment would otherwise skip a staging folder
# (noglob) or abort when there is none (failglob). Matching reads the folder,
# so it also finds a symbolic link whose target is gone.
#
# Returns 0 when the folder holds none, 2 when it holds one, and 3 when the
# check cannot be completed: an existing folder this user cannot list and
# search would match nothing, yet may hold a staging folder. Callers treat
# any status but 0 as a refusal.
interrupted_install() (
  local bin="$1/bin" path
  if [ -d "$bin" ] && { [ ! -r "$bin" ] || [ ! -x "$bin" ]; }; then return 3; fi
  set +o noglob
  shopt -u failglob nocaseglob
  shopt -s nullglob
  unset GLOBIGNORE
  local -a paths=("$bin/enclos.previous" "$bin"/.enclos-install.??????)

  for path in "${paths[@]}"; do
    if [ -e "$path" ] || [ -L "$path" ]; then return 2; fi
  done
  return 0
)

# Capture installation evidence before creating any files. See src/layout.rs
# for the state paths. Defaults also count when an earlier shell used them
# without the current overrides.
existing_install() {
  local bin="$1/bin" system="$2" path
  local -a paths=("$bin/enclos")

  if command -v enclos >/dev/null 2>&1; then return 0; fi
  case "${ENCLOS_HOME:-}" in /*) paths+=("$ENCLOS_HOME") ;; esac
  if [ "$system" = Darwin ]; then
    paths+=("$HOME/.enclos")
  else
    paths+=("$HOME/.config/enclos" "$HOME/.local/share/enclos")
    case "${XDG_CONFIG_HOME:-}" in /*) paths+=("$XDG_CONFIG_HOME/enclos") ;; esac
    case "${XDG_DATA_HOME:-}" in /*) paths+=("$XDG_DATA_HOME/enclos") ;; esac
  fi
  for path in "${paths[@]}"; do
    if [ -e "$path" ] || [ -L "$path" ]; then return 0; fi
  done
  return 1
}

# The checksum sits beside the archive, so whoever replaces one replaces both.
# GitHub's signed attestation says which workflow built the archive, and from
# which tag. Checking it needs GitHub's CLI, signed in: without it, the
# installer says what it could not check. With it, a failed check, one that
# could not reach GitHub included, installs nothing.
verify_provenance() {
  local archive="$1" tag="$2"
  if ! command -v gh >/dev/null 2>&1 \
    || ! gh attestation verify --help >/dev/null 2>&1 \
    || ! gh auth token --hostname github.com >/dev/null 2>&1; then
    printf 'Not checked: who built this archive. That needs the GitHub CLI (gh), signed in; see\n  %s/blob/main/docs/releases.md#checking-one\n' "$repository"
    return 0
  fi
  gh attestation verify "$archive" --hostname github.com \
    --repo victorbonnet/enclos \
    --signer-workflow victorbonnet/enclos/.github/workflows/release.yml \
    --source-ref "refs/tags/$tag" --deny-self-hosted-runners >/dev/null \
    || fail "Could not verify that enclos's release workflow built this archive from $tag (see the error above); nothing was installed."
  printf "Verified: enclos's release workflow built this archive from %s.\n" "$tag"
}

install_latest() {
  local prefix="$1"
  local tag digest named extra actual listing binary version

  need curl
  need tar
  need "${sha256[0]}"
  temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/enclos-install.XXXXXX")

  printf 'Finding the latest enclos release…\n'
  tag=$(latest_tag)
  printf 'Downloading enclos %s for %s…\n' "$tag" "$host_name"
  fetch --output "$temp_dir/$asset" "$repository/releases/download/$tag/$asset" \
    || fail "Could not download $asset for $tag; nothing was installed."
  fetch --output "$temp_dir/$asset.sha256" "$repository/releases/download/$tag/$asset.sha256" \
    || fail "Could not download the checksum for $tag; nothing was installed."

  # `read` fails at a missing final newline even when it read the line.
  read -r digest named extra < "$temp_dir/$asset.sha256" || [ -n "${digest:-}" ] \
    || fail "The release checksum file is invalid; nothing was installed."
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] && [ -z "$extra" ] \
    || fail "The release checksum file is invalid; nothing was installed."
  case "$named" in
    "$asset" | "*$asset") ;;
    *) fail "The release checksum names another file; nothing was installed." ;;
  esac
  actual=$("${sha256[@]}" "$temp_dir/$asset")
  [ "${actual%% *}" = "$digest" ] \
    || fail "The release checksum does not match; nothing was installed."
  verify_provenance "$temp_dir/$asset" "$tag"

  # Take only the expected executable, into a file created here: the archive's
  # paths, links, owners and modes never reach the host.
  listing=$(tar -tzf "$temp_dir/$asset") \
    || fail "The release archive cannot be read; nothing was installed."
  [ "$listing" = enclos ] \
    || fail "The release archive must hold only enclos; nothing was installed."
  binary="$temp_dir/enclos"
  tar -xOzf "$temp_dir/$asset" enclos > "$binary" \
    || fail "Could not unpack the release; nothing was installed."
  [ -s "$binary" ] || fail "The release executable is empty; nothing was installed."
  chmod 755 "$binary"
  version=$("$binary" --version) \
    || fail "The release executable did not run; nothing was installed."
  [ "$version" = "enclos ${tag#v}" ] \
    || fail "The release executable says '$version', not $tag; nothing was installed."

  [ ! -d "$prefix/bin/enclos" ] || fail "$prefix/bin/enclos is a folder."
  mkdir -p -- "$prefix/bin" 2>/dev/null \
    || fail "Cannot create $prefix/bin. Choose a folder you own with --prefix; nothing was installed."
  # Staged next to the destination, so the replacement is one atomic rename.
  staging_dir=$(mktemp -d "$prefix/bin/.enclos-install.XXXXXX")
  cp -- "$binary" "$staging_dir/enclos"
  mv -f -- "$staging_dir/enclos" "$prefix/bin/enclos"
  printf '%s\n' "$version"
}

main() {
  local prefix="${HOME:?HOME must be set}/.local" system macos machine systemd="" found existing=0 leftovers

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --prefix)
        [ "$#" -ge 2 ] && [ -n "$2" ] || fail "--prefix needs a value. Run with --help."
        prefix="$2"
        shift 2
        ;;
      --help | -h) usage; return 0 ;;
      *) fail "Unknown option: $1. Run with --help." ;;
    esac
  done
  case "$prefix" in
    /*) while [[ "$prefix" == */ ]]; do prefix="${prefix%/}"; done ;;
    *) fail "--prefix must be an absolute path." ;;
  esac
  [ -n "$prefix" ] || fail "Do not install into the filesystem root."

  leftovers=0
  interrupted_install "$prefix" || leftovers=$?
  case "$leftovers" in
    0) ;;
    2) fail "Leftover artifacts from a previous or interrupted install were found in $prefix/bin.
Leave all Enclos files and running processes untouched and open an issue for help:
  $repository/issues/new" ;;
    *) fail "Could not complete the check for leftover artifacts from a previous or interrupted install: $prefix/bin cannot be listed or searched. Nothing was installed.
Leave all Enclos files and running processes untouched and open an issue for help:
  $repository/issues/new" ;;
  esac

  system=$(uname -s)
  case "$system" in
    Darwin)
      # `uname -m` says x86_64 when this shell runs under Rosetta; the Mac decides.
      [ "$(uname -m)" = arm64 ] || [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] \
        || fail "enclos needs an Apple silicon Mac."
      macos=$(sw_vers -productVersion)
      case "${macos%%.*}" in '' | *[!0-9]*) fail "Cannot tell the macOS version." ;; esac
      [ "${macos%%.*}" -ge 15 ] || fail "macOS 15 or later is required (found $macos)."
      asset="enclos-aarch64-apple-darwin.tar.gz"
      host_name="Apple silicon"
      sha256=(shasum -a 256)
      ;;
    Linux)
      # The kernel's architecture decides: the binary is static, so it needs
      # nothing of the distribution, whose userland may be 32-bit.
      machine=$(uname -m)
      case "$machine" in
        x86_64 | amd64)
          asset="enclos-x86_64-unknown-linux-musl.tar.gz"
          host_name="Linux on x86_64"
          ;;
        aarch64 | arm64)
          asset="enclos-aarch64-unknown-linux-musl.tar.gz"
          host_name="Linux on arm64"
          ;;
        *) fail "enclos on Linux needs a 64-bit x86_64 or arm64 (aarch64) kernel (found $machine)." ;;
      esac
      sha256=(sha256sum)
      systemd=$(systemd_warning)
      ;;
    *) fail "enclos supports only macOS and Linux (found $system)." ;;
  esac
  [ "$(id -u)" != 0 ] || fail "Run the installer as yourself, without sudo."

  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  if existing_install "$prefix" "$system"; then
    existing=1
  fi
  install_latest "$prefix"

  if [ "$existing" -eq 1 ]; then
    printf '\nExisting enclos installation detected.\n'
  fi
  printf '\nInstalled enclos in %s/bin.\n' "$prefix"
  case ":$PATH:" in
    *":$prefix/bin:"*) ;;
    *) printf 'Add it to your PATH:\n  export PATH=%q:"$PATH"\n' "$prefix/bin" ;;
  esac
  found=$(command -v enclos 2>/dev/null || true)
  if [ -n "$found" ] && [ "$found" != "$prefix/bin/enclos" ]; then
    printf '\nAnother enclos comes first on your PATH: %s\n' "$found"
    printf 'Remove it (for one built with cargo: cargo uninstall enclos), or put %s first.\n' "$prefix/bin"
  fi
  if [ -n "$systemd" ]; then warn "$systemd"; fi
  if [ "$existing" -eq 1 ]; then
    printf '\nWarning: the installer installed or replaced the enclos binary in %s/bin while enclos services may still be running.\n' "$prefix"
    printf "A running service, such as the app bridge or a sandbox's proxy, may keep using the previous binary until it restarts. The installer stopped nothing and changed nothing else.\n"
    printf 'Follow the enclos 0.7.0 upgrade steps before starting sandboxes or the app bridge:\n  %s/blob/main/docs/release-notes/0.7.0.md#upgrading\n' "$repository"
  elif [ "$system" = Linux ]; then
    printf '\nNext, with the bubblewrap package installed:\n  enclos init\n  enclos doctor\n  enclos sandbox create lab --backend bubblewrap --template assistant\n'
    printf 'What Linux needs: %s/blob/main/docs/getting-started.md#linux-requirements\n' "$repository"
  else
    printf '\nNext:\n  enclos init\n  enclos sandbox create lab --template assistant\n  enclos runtime install hermes --sandbox lab\n'
  fi
}

main "$@"
