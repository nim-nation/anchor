#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
cd "$root"
mkdir -p bin
"$nimony" c -o:bin/anchor-server \
  -p:src -p:deps/stratus/src -p:deps/vessel/src -p:deps/jot/src \
  examples/server/main.nim
exec ./bin/anchor-server