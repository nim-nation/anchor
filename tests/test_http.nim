import std/[assertions, result, strutils, syncio]
import std/http/httpmsg
import vessel
import stratus/http
import anchor/[cookies, http]
import ./harness

proc exchange(headers: seq[Header] = @[]; body = ""): Exchange =
  let req = Request(meth: "GET", methodTag: TagId(0'u32), path: "/",
                    query: "", headers: headers, body: body,
                    peer: "127.0.0.1")
  result = newExchange(req, resolver(newGraph()), newHttpTags())

# setCookie before respond survives the terminal response.
let x1 = exchange()
x1.setCookie(Cookie(name: "theme", value: "dark", path: "/", secure: true,
                    httpOnly: true, sameSite: ssLax))
x1.respond(text("ok"))
eqInt(x1.pending.headers.getAll("Set-Cookie").len, 1, "one set-cookie")
check(x1.pending.headers.get("Set-Cookie").startsWith("theme=dark"), "cookie name/value")

# Multiple cookies are separate headers.
let x2 = exchange()
x2.setCookie(Cookie(name: "a", value: "1"))
x2.setCookie(Cookie(name: "b", value: "2"))
x2.respond(text("ok"))
eqInt(x2.pending.headers.getAll("Set-Cookie").len, 2, "two set-cookie headers")

# deleteCookie expires with Max-Age and Expires.
let x3 = exchange()
x3.deleteCookie("sid")
x3.respond(text("ok"))
let deleted = x3.pending.headers.get("Set-Cookie")
check(deleted.contains("Max-Age=-1"), "delete max-age")
check(deleted.contains("Expires="), "delete expires")

# Multiple Cookie request headers are joined and parsed.
let x4 = exchange(@[Header(name: "Cookie", value: "a=1"),
                    Header(name: "Cookie", value: "b=2")])
let jar = cookies(x4)
eqStr(jar.get("a"), "1", "first cookie header")
eqStr(jar.get("b"), "2", "second cookie header")

# An invalid cookie is a 500, not a malformed wire value.
let x5 = exchange()
x5.setCookie(Cookie(name: "bad name", value: "x"))
eqInt(x5.pending.status, 500, "invalid cookie fails closed")

finish()