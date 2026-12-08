#!/usr/bin/env bash
# Deploy ELAH's Cloudflare Worker from a pinned, checksummed release with `wrangler`.
#
#   ./deploy-pinned.sh 7              # download Worker 7, verify its SHA-256, then deploy
#   ./deploy-pinned.sh 7 --dry-run    # download and verify only; deploy nothing
#
# The Worker file and its published SHA-256 come from ELAH_KIT_BASE (default https://gate.elahsecurity.com/static/kit).
# The same SHA-256 is committed in this repository under the git tag worker-v<N> (elah-gate/static/kit/); compare the
# two if you want to be sure the gate has not been tampered with. Nothing is deployed unless the checksum matches.
# Your Worker's variables and secrets are kept (--keep-vars): only the code changes.
set -euo pipefail

version="${1:-}"
dry_run=""
[[ "${2:-}" == "--dry-run" ]] && dry_run=1
if [[ ! "$version" =~ ^[0-9]+$ ]]; then
  echo "usage: $0 <worker version number> [--dry-run]   e.g. $0 7" >&2
  exit 2
fi

base="${ELAH_KIT_BASE:-https://gate.elahsecurity.com/static/kit}"
name="${ELAH_WORKER_NAME:-elah}"
wrangler="${WRANGLER:-npx --yes wrangler@4}"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT

file="elah-worker-$version.js"
curl --fail --silent --show-error --location "$base/$file" --output "$dir/$file"
curl --fail --silent --show-error --location "$base/$file.sha256" --output "$dir/$file.sha256"

expected="$(awk '{print $1}' "$dir/$file.sha256" | head -n1)"
if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
  echo "The published checksum for Worker $version is not a SHA-256. Nothing was deployed." >&2
  exit 1
fi
actual="$(cd "$dir" && { shasum -a 256 "$file" 2>/dev/null || sha256sum "$file"; } | awk '{print $1}')"
if [[ "$actual" != "$expected" ]]; then
  echo "Checksum mismatch for $file: expected $expected, got $actual. Nothing was deployed." >&2
  exit 1
fi
echo "Checksum OK: $file  $actual"

if [[ -n "$dry_run" ]]; then
  echo "Dry run: nothing deployed."
  exit 0
fi
# shellcheck disable=SC2086
$wrangler deploy "$dir/$file" --name "$name" --compatibility-date 2026-10-01 --keep-vars
