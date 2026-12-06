## anchor/http — the Stratus adapter for cookies.
##
## The core cookie values live in anchor/cookies; this module is the only
## place that knows about `Exchange` and `Response`.

import std/[options, result, strutils, times]
import stratus/http
import ./cookies

proc cookies*(x: Exchange): Cookies =
  ## Parse every `Cookie` request header, in order.
  let lines = x.headerAll("Cookie")
  if lines.len == 0:
    return parseCookies("")
  var joined = lines[0]
  var i = 1
  while i < lines.len:
    joined.add "; "
    joined.add lines[i]
    inc i
  result = parseCookies(joined)

proc setCookie*(x: Exchange; c: Cookie) =
  ## Append one `Set-Cookie` header. Stratus merges pending headers into the
  ## terminal response, so this works before or after `respond`.
  case serialize(c)
  of Ok(value):
    x.pending.headers.add("Set-Cookie", value)
  of Err(e):
    x.fail(internal("cookie " & c.name & ": " & e.detail))

proc setCookie*(x: Exchange; cfg: CookieConfig; value: string) =
  x.setCookie(cookie(cfg, value))

proc deleteCookie*(x: Exchange; cfg: CookieConfig) =
  ## Expire the cookie with the same name and attributes.
  var c = cookie(cfg, "")
  c.maxAge = -1
  c.expires = some(fromUnix(0))
  x.setCookie(c)

proc deleteCookie*(x: Exchange; name: string; path = "/";
                   secure = true; httpOnly = true; sameSite = ssLax) =
  ## Expire a cookie by name. Pass the same Path/Secure/SameSite the cookie
  ## was set with.
  let cfg = CookieConfig(name: name, path: path, domain: "", secure: secure,
                         httpOnly: httpOnly, sameSite: sameSite, maxAge: -1)
  x.deleteCookie(cfg)
