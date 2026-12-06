## Signed double-submit CSRF with Origin/Referer.
##
##   ./run.sh
##   curl -c /tmp/csrf.jar -s localhost:18091/csrf
##   TOKEN=$(curl -b /tmp/csrf.jar -c /tmp/csrf.jar -s localhost:18091/csrf)
##   curl -i -b /tmp/csrf.jar -X POST \
##        -H "X-XSRF-TOKEN: $TOKEN" \
##        -H "Origin: http://localhost:18091" \
##        localhost:18091/submit
##
## The POST without the token (or with a foreign Origin) is a 403.

import std/[envvars, result, strutils, syncio]
import vessel
import stratus
import anchor

{.feature: "assumeSync".}

proc devKeys(): CookieKeys =
  let configured = keysFromEnv()
  case validateKeys(configured)
  of Ok(_): result = configured
  of Err(_):
    echo "warning: using the built-in development key"
    var raw: seq[byte] = @[]
    var i = 0
    while i < 32:
      raw.add byte(i + 1)
      inc i
    result = CookieKeys(current: raw, previous: @[])

proc portFromEnv(): uint16 =
  let s = getEnv("STRATUS_PORT")
  if s.len == 0:
    return 18091'u16
  try:
    result = uint16(parseInt(s))
  except:
    result = 18091'u16

let port = portFromEnv()
let cfg = developmentCsrfConfig(devKeys(), "http://localhost:" & $port)

proc home(x: Exchange) {.passive.} =
  x.respond(text("home"))

proc showToken(x: Exchange) {.passive.} =
  x.respond(text(csrfToken(x)))

proc submit(x: Exchange) {.passive.} =
  x.respond(text("submitted"))

let app = stratus(newGraph())
  .around(csrfMiddleware(cfg))
  .mount("/", routes()
    .get("/", home)
    .get("/csrf", showToken)
    .post("/submit", submit))

proc main() {.passive, raises.} =
  case validateCsrfConfig(cfg)
  of Ok(_): discard
  of Err(e):
    echo "csrf config: ", e.detail
    quit 1
  run(app, defaultConfig(port))

try:
  main()
except:
  echo "server failed"