#!/usr/bin/env bash
# Prints the mark a build of enclos carries (ADR 0092, proposed), one
# NAME=value per line, as `cargo build` reads them from its environment
# (src/build.rs) and GitHub's `$GITHUB_ENV` takes them. The workflow that
# builds releases and Dev builds uses it. tests: scripts/tests.
#
# Usage: scripts/build-mark.sh TRACK
#
# TRACK is `release` or `dev`. The build number is how many commits lead to
# the one checked out, so the whole history must be there, the commit must be
# on origin/main's first-parent history, and a release's number higher than
# that of every other release. Only for a build that is published: a trial's
# number would be that of another build.
set -euo pipefail

usage() { echo "usage: $0 release|dev" >&2; exit 2; }
fail() { echo "$0: $1" >&2; exit 1; }

[ "$#" -eq 1 ] || usage
track="$1"
case "$track" in release | dev) ;; *) usage ;; esac

[ "$(git rev-parse --is-shallow-repository)" = false ] \
  || fail "this checkout is shallow, so its build number would be wrong; fetch the whole history"
commit=$(git rev-parse --verify 'HEAD^{commit}')
number=$(git rev-list --count "$commit")

# Numbers only rise along first parents: a commit merged in from another branch
# is an ancestor of main too, but can have the number of one made on main.
mainline=$(git rev-list --first-parent refs/remotes/origin/main) \
  || fail "cannot read the history of origin/main"
grep -qxF "$commit" <<< "$mainline" \
  || fail "$commit is not on main's first-parent history, so its build number says nothing"
if [ "$track" = release ]; then
  while read -r tag; do
    other=$(git rev-parse --verify "refs/tags/$tag^{commit}")
    # Only the tag that triggered this build can share its number.
    if [ "${GITHUB_REF:-}" = "refs/tags/$tag" ] && [ "$other" = "$commit" ]; then
      continue
    fi
    theirs=$(git rev-list --count "$other")
    [ "$theirs" -lt "$number" ] \
      || fail "this release's build number, $number, is not higher than $tag's, $theirs"
  done < <(git tag --list 'v[0-9]*')
fi

printf 'ENCLOS_BUILD_TRACK=%s\nENCLOS_BUILD_NUMBER=%s\nENCLOS_BUILD_COMMIT=%s\n' \
  "$track" "$number" "$commit"
