#!/bin/sh
# Compile every example with the toolchain that runs the tests.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
tmp=$(mktemp -d /tmp/anchor-examples.XXXXXX)
trap 'rm -rf "$tmp"' EXIT

cd "$root"
compile() {
  src=$1
  out=$2
  "$nimony" c -o:"$tmp/$out" \
    -p:src -p:deps/stratus/src -p:deps/vessel/src -p:deps/jot/src -p:deps/glyph/src \
    "$src" >/dev/null
}

compile examples/parse_cookies.nim parse_cookies
compile examples/sign_cookie.nim sign_cookie
compile examples/seal_cookie.nim seal_cookie
compile examples/server/main.nim server
compile examples/csrf/main.nim csrf

echo "examples: ok"