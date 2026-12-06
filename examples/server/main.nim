## The Stratus cookie adapter: read, set and delete.
##
##   ./run.sh
##   curl -i localhost:18090/
##   curl -i -c /tmp/anchor.jar localhost:18090/set
##   curl -i -b /tmp/anchor.jar localhost:18090/
##   curl -i -b /tmp/anchor.jar localhost:18090/clear

import std/[envvars, strutils, syncio]
import vessel
import stratus
import anchor

{.feature: "assumeSync".}

let cfg = developmentCookieConfig("theme")

proc show(x: Exchange) {.passive.} =
  x.respond(text("theme=" & cookies(x).get("theme")))

proc setTheme(x: Exchange) {.passive.} =
  x.setCookie(cfg, "dark")
  x.respond(text("set"))

proc clearTheme(x: Exchange) {.passive.} =
  x.deleteCookie(cfg)
  x.respond(text("cleared"))

proc portFromEnv(): uint16 =
  let s = getEnv("STRATUS_PORT")
  if s.len == 0:
    return 18090'u16
  try:
    result = uint16(parseInt(s))
  except:
    result = 18090'u16

let app = stratus(newGraph())
  .mount("/", routes()
    .get("/", show)
    .get("/set", setTheme)
    .get("/clear", clearTheme))

proc main() {.passive, raises.} =
  run(app, defaultConfig(portFromEnv()))

try:
  main()
except:
  echo "server failed"