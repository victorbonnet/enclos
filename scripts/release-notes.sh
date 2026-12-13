#!/usr/bin/env bash
# Picks a release's notes: `docs/release-notes/<VERSION>.md` in the checkout
# it runs from (on a release, the tagged commit), copied to OUT_FILE. The
# release workflow creates the release with that copy, so a missing or empty
# file fails here, before any release exists. tests: scripts/tests.
#
# Usage: scripts/release-notes.sh VERSION OUT_FILE
#
# VERSION is the version the build job checked against Cargo.toml and the
# tag, without the tag's leading `v`: `0.6.0` for the tag `v0.6.0`.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: $0 VERSION OUT_FILE" >&2; exit 2; }
version="$1"
out="$2"

# A version as Cargo writes one, with its prerelease suffix and build
# metadata if any (`0.7.0-rc.1+build.5`), so it names a file in
# docs/release-notes and nothing else.
if [[ "$version" == v* ]]; then
  echo "$0: $version is a tag; give its version, without the v" >&2
  exit 2
fi
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  echo "$0: $version is not a release version" >&2
  exit 2
fi

notes="docs/release-notes/$version.md"
if [ -L "$notes" ] || [ ! -f "$notes" ]; then
  echo "$0: no release notes at $notes; write them before tagging v$version" >&2
  exit 1
fi
if [ ! -s "$notes" ]; then
  echo "$0: $notes is empty" >&2
  exit 1
fi

mkdir -p -- "$(dirname -- "$out")"
cp -- "$notes" "$out"
printf '%s\n' "$notes"
