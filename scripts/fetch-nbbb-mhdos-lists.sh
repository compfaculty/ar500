#!/usr/bin/env bash
# Downloads nginx-ultimate-bad-bot-blocker generator lists and emits mhdos-rs-ready files.
# Source: https://github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker (MIT)
# Complexity: O(download) + O(lines); safe for occasional lab refresh.
set -euo pipefail

BASE="https://raw.githubusercontent.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker/master/_generator_lists"
OUT="${1:-./nbbb-mhdos-lists}"

mkdir -p "$OUT"

fetch() {
  local name="$1"
  curl -fsSL "$BASE/$name" -o "$OUT/$name"
}

fetch "bad-user-agents.list"
fetch "bad-referrers.list"
fetch "fake-googlebots.list"

# Strip empty lines and comments; copy for mhdos --useragents-file
grep -v '^[[:space:]]*$' "$OUT/bad-user-agents.list" | grep -v '^[[:space:]]*#' >"$OUT/mhdos-bad-user-agents.txt" || true
grep -v '^[[:space:]]*$' "$OUT/fake-googlebots.list" | grep -v '^[[:space:]]*#' >"$OUT/mhdos-fake-googlebots.txt" || true

# Hostname -> https://host/ prefix (mhdos appends percent-encoded target URL)
: >"$OUT/mhdos-bad-referer-prefixes.txt"
while IFS= read -r line || [[ -n "$line" ]]; do
  line="${line#"${line%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  [[ -z "$line" || "$line" == \#* ]] && continue
  printf 'https://%s/\n' "$line"
done <"$OUT/bad-referrers.list" >>"$OUT/mhdos-bad-referer-prefixes.txt"

echo "Wrote under $OUT:"
echo "  mhdos-bad-user-agents.txt       -> mhdos-rs --useragents-file"
echo "  mhdos-bad-referer-prefixes.txt  -> mhdos-rs --referers-file"
echo "  mhdos-fake-googlebots.txt       -> optional --useragents-file"
echo "  *.list                          -> upstream snapshots"
