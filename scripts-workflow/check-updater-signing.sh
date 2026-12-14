#!/usr/bin/env bash
set +x
set -euo pipefail

fail() {
  printf '::error::%s\n' "$1" >&2
  exit 1
}

tauri_cli="${1:?Usage: check-updater-signing.sh /path/to/tauri [tauri.conf.json]}"
config="${2:-src-tauri/tauri.conf.json}"
[[ -x "$tauri_cli" ]] || fail 'The Tauri signing CLI is unavailable.'
[[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]] || fail 'TAURI_PRIVATE_KEY is missing or empty.'

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
printf '%s\n' 'NetVerge updater signing preflight' > "$tmp/payload.txt"

if ! jq -ej '.plugins.updater.pubkey | strings | select(test("\\A[A-Za-z0-9+/]+={0,2}\\z"))' "$config" \
  | base64 --decode > "$tmp/updater.pub"; then
  fail 'The updater public key in the Tauri configuration is missing or invalid.'
fi

# Use the same signer as the build. Never emit its output or pass a secret via argv.
if ! timeout 45s "$tauri_cli" signer sign --app-version 0.0.0 "$tmp/payload.txt" </dev/null >/dev/null 2>&1; then
  fail 'Tauri could not sign with TAURI_PRIVATE_KEY and TAURI_KEY_PASSWORD. Check the original key-file contents and its passphrase.'
fi

unset TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PASSWORD

# Tauri writes a base64-encoded Minisign signature; verify the decoded signature.
if ! base64 --decode "$tmp/payload.txt.sig" > "$tmp/payload.minisig" 2>/dev/null \
  || ! minisign -V -q -m "$tmp/payload.txt" -p "$tmp/updater.pub" -x "$tmp/payload.minisig" >/dev/null 2>&1; then
  fail 'The signature does not verify against the updater public key in the Tauri configuration. Do not replace an existing updater key without a migration plan.'
fi

printf '%s\n' 'Updater signing preflight passed.'
