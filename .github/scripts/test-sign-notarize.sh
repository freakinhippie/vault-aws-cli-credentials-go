#!/usr/bin/env bash
set -euo pipefail
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/bin" "$fixture/tmp"
cat > "$fixture/bin/tool" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
case "$(basename "$0")" in
  codesign) if [ "${TEST_MODE}" = signing_failure ]; then exit 1; fi ;;
  ditto) touch "${@: -1}" ;;
  xcrun)
    if [ "${TEST_MODE}" = service_failure ]; then exit 1; fi
    echo '{"status":"Accepted"}' ;;
  plutil)
    case "${TEST_MODE}" in
      rejected) echo Invalid ;;
      malformed) exit 1 ;;
      *) echo Accepted ;;
    esac ;;
esac
STUB
chmod +x "$fixture/bin/tool"
for tool in codesign ditto xcrun plutil; do
  ln -s tool "$fixture/bin/$tool"
done
export PATH="$fixture/bin:$PATH"
export TMPDIR="$fixture/tmp"
export APPLE_CODESIGN_IDENTITY='test identity'
export APPLE_NOTARY_KEY_ID='test key'
export APPLE_NOTARY_ISSUER_ID='test issuer'
export APPLE_NOTARY_KEY_PATH="$fixture/key.p8"
touch "$APPLE_NOTARY_KEY_PATH" "$fixture/binary with spaces"
for TEST_MODE in accepted rejected malformed signing_failure service_failure; do
  export TEST_MODE
  result=0
  bash .github/scripts/sign-notarize-darwin.sh "$fixture/binary with spaces" > "$fixture/log" 2>&1 || result=$?
  if [ "$TEST_MODE" = accepted ]; then
    test "$result" -eq 0
  else
    test "$result" -ne 0
  fi
  test -z "$(ls -A "$fixture/tmp")"
done
unset APPLE_NOTARY_KEY_ID
if bash .github/scripts/sign-notarize-darwin.sh "$fixture/binary with spaces" > "$fixture/log" 2>&1; then
  echo 'Missing signing configuration was accepted' >&2
  exit 1
fi
echo 'Signing/notarization acceptance, rejection, failures, and cleanup passed'
