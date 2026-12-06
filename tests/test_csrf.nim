import std/[assertions, result, strutils, syncio]
import std/http/httpmsg
import vessel
import stratus/http
import anchor/[cookies, crypto, csrf]
import ./harness

var raw = newSeq[byte](32)
var i = 0
while i < 32:
  raw[i] = byte(i + 7)
  inc i

var keys: CookieKeys
case newCookieKeys(raw)
of Ok(k): keys = k
of Err(e): raiseAssert("keys: " & e.detail)

let cfg = csrfConfig(keys, "https://app.example")

proc okHandler(x: Exchange) {.passive, closure.} =
  x.respond(text("ok"))

proc exchange(meth: string; headers: seq[Header] = @[]; body = ""): Exchange =
  let req = Request(meth: meth, methodTag: TagId(0'u32), path: "/",
                    query: "", headers: headers, body: body,
                    peer: "127.0.0.1")
  result = newExchange(req, resolver(newGraph()), newHttpTags())

proc tokenOf(x: Exchange): string =
  let header = x.pending.headers.get("Set-Cookie")
  let prefix = "XSRF-TOKEN="
  if not header.startsWith(prefix):
    return ""
  let start = prefix.len
  var stop = header.find(';')
  if stop < 0:
    stop = header.len
  result = header[start ..< stop]

# A safe GET issues a token and calls the inner handler.
let g = exchange("GET")
let mw = csrfMiddleware(cfg)
let h = mw(okHandler)
h(g)
eqInt(g.pending.status, 200, "GET passthrough")
let token = tokenOf(g)
check(token.len > 0, "GET issues a token")
eqInt(g.pending.headers.getAll("Set-Cookie").len, 1, "one csrf cookie")
check(g.pending.headers.get("Vary").contains("Cookie"), "CSRF response varies on Cookie")

# The same token is reused within the request.
let g2 = exchange("GET")
let h2 = mw(proc (x: Exchange) {.passive, closure.} =
  discard csrfToken(x)
  discard csrfToken(x)
  x.respond(text("ok")))
h2(g2)
eqInt(g2.pending.headers.getAll("Set-Cookie").len, 1, "token reused")

# An existing Vary is preserved, not replaced.
let gv = exchange("GET")
let hv = mw(proc (x: Exchange) {.passive, closure.} =
  x.pending.headers.setHeader("Vary", "Accept-Encoding")
  x.respond(text("ok")))
hv(gv)
eqStr(gv.pending.headers.get("Vary"), "Accept-Encoding, Cookie",
      "existing Vary preserved")

# A valid POST with header + Origin passes.
let p1 = exchange("POST", @[
  Header(name: "Cookie", value: "XSRF-TOKEN=" & token),
  Header(name: "X-XSRF-TOKEN", value: token),
  Header(name: "Origin", value: "https://app.example")])
h(p1)
eqInt(p1.pending.status, 200, "valid POST")

# Without the token it is a 403.
let p2 = exchange("POST", @[Header(name: "Origin", value: "https://app.example")])
h(p2)
eqInt(p2.pending.status, 403, "missing token is 403")

# A cross-site Origin is a 403.
let p3 = exchange("POST", @[
  Header(name: "Cookie", value: "XSRF-TOKEN=" & token),
  Header(name: "X-XSRF-TOKEN", value: token),
  Header(name: "Origin", value: "https://evil.example")])
h(p3)
eqInt(p3.pending.status, 403, "cross-origin is 403")

# X-Forwarded-Proto is honored (first hop) when trustProxy is on.
var proxied = cfg
proxied.trustProxy = true
let px = exchange("POST", @[
  Header(name: "Cookie", value: "XSRF-TOKEN=" & token),
  Header(name: "X-XSRF-TOKEN", value: token),
  Header(name: "Host", value: "app.example"),
  Header(name: "X-Forwarded-Proto", value: "https, http"),
  Header(name: "Origin", value: "https://app.example")])
csrfMiddleware(proxied)(okHandler)(px)
eqInt(px.pending.status, 200, "trustProxy uses the first forwarded scheme")

# The form field works too.
let p4 = exchange("POST",
  @[Header(name: "Cookie", value: "XSRF-TOKEN=" & token),
    Header(name: "Origin", value: "https://app.example")],
  "_csrf=" & token)
h(p4)
eqInt(p4.pending.status, 200, "form token")

# An expired token is rejected.
case signCookie(cfg.cookie.name, "1.abc", keys)
of Ok(expired):
  let p5 = exchange("POST", @[
    Header(name: "Cookie", value: "XSRF-TOKEN=" & expired),
    Header(name: "X-XSRF-TOKEN", value: expired),
    Header(name: "Origin", value: "https://app.example")])
  h(p5)
  eqInt(p5.pending.status, 403, "expired token")
of Err(e):
  raiseAssert("expired sign: " & e.detail)

finish()