#!/usr/bin/env bash
# Build hook: complete signing and notarization before GoReleaser can publish.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo 'Expected one Darwin binary path' >&2
  exit 1
fi
for name in APPLE_CODESIGN_IDENTITY APPLE_NOTARY_KEY_PATH APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID; do
  if [ -z "${!name:-}" ]; then
    echo "Missing signing/notarization setting: $name" >&2
    exit 1
  fi
done
if [ ! -f "$APPLE_NOTARY_KEY_PATH" ]; then
  echo 'Notary API key file is missing' >&2
  exit 1
fi

umask 077
notary_tmp=$(mktemp -d "${TMPDIR:-/tmp}/vaultcreds-notary.XXXXXX")
trap 'rm -rf "$notary_tmp"' EXIT

codesign --force --timestamp --options runtime --sign "$APPLE_CODESIGN_IDENTITY" "$1"
codesign --verify --strict "$1"
ditto -c -k --keepParent "$1" "$notary_tmp/submission.zip"
xcrun notarytool submit "$notary_tmp/submission.zip" \
  --key "$APPLE_NOTARY_KEY_PATH" \
  --key-id "$APPLE_NOTARY_KEY_ID" \
  --issuer "$APPLE_NOTARY_ISSUER_ID" \
  --wait --output-format json > "$notary_tmp/result.json"
status=$(plutil -extract status raw -o - "$notary_tmp/result.json")
if [ "$status" != Accepted ]; then
  echo 'Apple notarization did not accept the binary; refusing publication' >&2
  exit 1
fi
