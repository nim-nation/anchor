#!/bin/sh
# Integration stage: real servers + curl for the server/csrf examples.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
"$root/tests/examples_integration.sh"
