#!/bin/sh
# anchor is a cookie package. It must not reach sessions, auth, SQL or the
# app policy layer; its core must compile without Stratus.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
tmp=$(mktemp -d /tmp/anchor-check.XXXXXX)
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/probe.nim" <<'EOF'
import anchor
let c = Cookie(name: "a", value: "1")
discard c
EOF

cd "$root"
if ! "$nimony" c -p:src -p:deps/stratus/src -p:deps/vessel/src -p:deps/jot/src -p:deps/glyph/src \
    --depfile:"$tmp/dep.nif" "$tmp/probe.nim" >/dev/null 2>&1; then
  echo "anchor-check: FAIL (probe did not compile)"
  exit 1
fi
if grep -Eq 'helm|siphon|breeze' "$tmp/dep.nif"; then
  echo "anchor-check: FAIL (reaches a package above anchor)"
  grep -E 'helm|siphon|breeze' "$tmp/dep.nif" | head -20
  exit 1
fi

cat > "$tmp/core.nim" <<'EOF'
import anchor/cookies
import anchor/crypto
import anchor/keys
discard
EOF
if ! "$nimony" c -p:src --depfile:"$tmp/core.nif" "$tmp/core.nim" >/dev/null 2>&1; then
  echo "anchor-check: FAIL (core does not compile without Stratus)"
  exit 1
fi
if grep -Eq 'stratus|vessel|jot|helm|siphon|breeze' "$tmp/core.nif"; then
  echo "anchor-check: FAIL (core reaches an HTTP or app package)"
  grep -E 'stratus|vessel|jot|helm|siphon|breeze' "$tmp/core.nif" | head -20
  exit 1
fi

"$root/ci/check_examples.sh"
# Tests live in run-tests.sh, a separate CI job (test stage).
# Integration: ci/integration.sh (integration job).
echo "anchor-check: ok"