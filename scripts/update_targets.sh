#!/usr/bin/env bash
# Rebuild targets.csv: the fixed signatory and .gov rows, plus the Tranco top
# 1,000. Pass a Tranco list ID to pin a list; with no argument the script uses
# the ID in data/tranco_list_id.txt, or today's list if that file is missing.
#
#   scripts/update_targets.sh            # reuse the pinned list
#   scripts/update_targets.sh latest     # move to today's list
#   scripts/update_targets.sh 6GQ4X      # pin a specific list
set -euo pipefail
cd "$(dirname "$0")/.."

id="${1:-}"
if [ -z "$id" ] && [ -s data/tranco_list_id.txt ]; then
  id="$(tr -d '[:space:]' < data/tranco_list_id.txt)"
fi
if [ -z "$id" ] || [ "$id" = "latest" ]; then
  id="$(curl -fsSL https://tranco-list.eu/top-1m-id | tr -d '[:space:]')"
fi
case "$id" in *[!A-Za-z0-9]*|"") echo "bad Tranco list ID: $id" >&2; exit 1;; esac

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL "https://tranco-list.eu/download/$id/1000" -o "$tmp"

{
  cat data/targets_fixed.csv
  # Keep only well-formed "rank,domain" rows.
  tr -d '\r' < "$tmp" | awk -F, '
    $1 ~ /^[0-9]+$/ && $2 ~ /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/ && NF == 2 {
      printf "tranco1k,,tranco,%s,%s\n", $2, $1
    }'
} > targets.csv

echo "$id" > data/tranco_list_id.txt
echo "Tranco list $id: $(grep -c '^tranco1k,' targets.csv) domains; $(($(wc -l < targets.csv) - 1)) targets in all"
