#!/bin/sh
# Real server + curl for the HTTP examples: cookies and CSRF.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
tmp=$(mktemp -d /tmp/anchor-examples-it.XXXXXX)
p1=
p2=
cleanup() {
  if [ -n "$p1" ]; then kill "$p1" 2>/dev/null || true; fi
  if [ -n "$p2" ]; then kill "$p2" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; exit 1; }

cd "$root"
"$nimony" c -o:"$tmp/server" \
  -p:src -p:deps/stratus/src -p:deps/vessel/src -p:deps/jot/src \
  examples/server/main.nim >/dev/null
"$nimony" c -o:"$tmp/csrf" \
  -p:src -p:deps/stratus/src -p:deps/vessel/src -p:deps/jot/src \
  examples/csrf/main.nim >/dev/null

wait_for() {
  port=$1
  path=$2
  i=0
  while [ "$i" -lt 100 ]; do
    if curl -fsS "http://127.0.0.1:$port$path" >/dev/null 2>&1; then return 0; fi
    i=$((i + 1))
    sleep 0.1
  done
  return 1
}

export STRATUS_PORT=18090
"$tmp/server" >"$tmp/server.log" 2>&1 &
p1=$!
wait_for 18090 / || fail "anchor server did not start"

body=$(curl -fsS http://127.0.0.1:18090/)
[ "$body" = "theme=" ] || fail "initial cookie: $body"
body=$(curl -fsS -c "$tmp/cookies.jar" http://127.0.0.1:18090/set)
[ "$body" = "set" ] || fail "set: $body"
body=$(curl -fsS -b "$tmp/cookies.jar" http://127.0.0.1:18090/)
[ "$body" = "theme=dark" ] || fail "read: $body"
body=$(curl -fsS -b "$tmp/cookies.jar" -c "$tmp/cookies.jar" http://127.0.0.1:18090/clear)
[ "$body" = "cleared" ] || fail "clear: $body"
body=$(curl -fsS -b "$tmp/cookies.jar" http://127.0.0.1:18090/)
[ "$body" = "theme=" ] || fail "after clear: $body"

kill "$p1"
wait "$p1" 2>/dev/null || true
p1=

export STRATUS_PORT=18091
"$tmp/csrf" >"$tmp/csrf.log" 2>&1 &
p2=$!
wait_for 18091 / || fail "csrf server did not start"
token=$(curl -fsS -c "$tmp/csrf.jar" http://127.0.0.1:18091/csrf)
[ -n "$token" ] || fail "no csrf token"
code=$(curl -s -o /dev/null -w '%{http_code}' -b "$tmp/csrf.jar" \
  -X POST -H "Origin: http://localhost:18091" \
  http://127.0.0.1:18091/submit)
[ "$code" = "403" ] || fail "missing token: $code"
body=$(curl -fsS -b "$tmp/csrf.jar" -c "$tmp/csrf.jar" -X POST \
  -H "X-XSRF-TOKEN: $token" \
  -H "Origin: http://localhost:18091" \
  http://127.0.0.1:18091/submit)
[ "$body" = "submitted" ] || fail "valid token: $body"
kill "$p2"
wait "$p2" 2>/dev/null || true
p2=

echo "anchor examples integration: ok"