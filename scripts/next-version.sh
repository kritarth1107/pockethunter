#!/usr/bin/env bash
# Prints the next release version (strict SemVer 2.0.0), worked out from
# git tags and Conventional Commit messages.
#
#   scripts/next-version.sh beta    ->  0.4.0-beta.3   (default)
#   scripts/next-version.sh stable  ->  0.4.0
#
# Rules
#   - The target version is the last stable tag (vX.Y.Z) bumped by the
#     strongest change since then:
#       BREAKING CHANGE / "type!:"  -> major   (minor while the major is 0)
#       feat:                        -> minor
#       anything else (fix:, ...)    -> patch
#   - With no stable tag yet, the series starts from INITIAL_STABLE and the
#     first series is at least a minor bump (0.3.0 -> 0.4.0).
#   - Betas count up per target version: X.Y.Z-beta.1, -beta.2, ...
set -euo pipefail
mode="${1:-beta}"
INITIAL_STABLE="${INITIAL_STABLE:-0.3.0}"

last_stable="$(git tag --list 'v*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n1 || true)"
if [[ -n "$last_stable" ]]; then
  base="${last_stable#v}"
  log="$(git log --format='%s%n%b' "${last_stable}..HEAD")"
else
  base="$INITIAL_STABLE"
  log="$(git log --format='%s%n%b' HEAD)"
fi

level=patch
if grep -qE '^[a-zA-Z]+(\([^)]*\))?!:|^BREAKING[ -]CHANGE' <<<"$log"; then
  level=major
elif grep -qE '^feat(\([^)]*\))?:' <<<"$log"; then
  level=minor
fi
if [[ -z "$last_stable" && "$level" == patch ]]; then
  level=minor
fi

IFS=. read -r major minor patch <<<"$base"
case "$level" in
  major) if (( major == 0 )); then minor=$((minor + 1)); patch=0; else major=$((major + 1)); minor=0; patch=0; fi ;;
  minor) minor=$((minor + 1)); patch=0 ;;
  patch) patch=$((patch + 1)) ;;
esac
next="${major}.${minor}.${patch}"

if [[ "$mode" == stable ]]; then
  echo "$next"
  exit 0
fi
last_beta="$(git tag --list "v${next}-beta.*" | sed -nE 's/^v.*-beta\.([0-9]+)$/\1/p' | sort -n | tail -n1)"
echo "${next}-beta.$(( ${last_beta:-0} + 1 ))"
