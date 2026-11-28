#!/bin/sh
# Refresh the offline OFAC sanctioned-address list (analyze/assets/ofac.tsv).
# Source: OFAC SDN list as extracted by github.com/0xB10C/ofac-sanctioned-digital-currency-addresses (branch "lists").
set -e
cd "$(dirname "$0")/.."
REPO=0xB10C/ofac-sanctioned-digital-currency-addresses
out=analyze/assets/ofac.tsv
date="$(gh api "repos/$REPO/commits/lists" --jq '.commit.committer.date' 2>/dev/null || date -u +%FT%TZ)"
tmp="$(mktemp)"
for f in $(gh api "repos/$REPO/contents?ref=lists" --jq '.[].name' | grep '^sanctioned_addresses_.*\.txt$'); do
  coin="${f#sanctioned_addresses_}"; coin="${coin%.txt}"
  curl -sfL "https://raw.githubusercontent.com/$REPO/lists/$f" | tr -d '\r' | sed '/^$/d' | sed "s/^/$coin\t/" >> "$tmp"
done
{ echo "# OFAC SDN digital currency addresses — source: US Treasury OFAC via $REPO (lists branch, $date)"; sort -u "$tmp"; } > "$out"
rm -f "$tmp"
echo "$(grep -vc '^#' "$out") addresses written to $out"
