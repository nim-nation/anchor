#!/bin/sh
# The core examples are standalone and exit. The HTTP examples are servers:
# start them with examples/server/run.sh and examples/csrf/run.sh.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
cd "$root"
for f in examples/parse_cookies.nim examples/sign_cookie.nim examples/seal_cookie.nim; do
  echo "== $f"
  "$nimony" c -r "$f"
done
echo "server examples: examples/server/run.sh, examples/csrf/run.sh"