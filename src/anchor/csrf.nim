## anchor/csrf — signed double-submit CSRF protection.
##
## The token is a signed cookie. The client echoes the same token in
## `X-XSRF-TOKEN` (or the `_csrf` form field). SameSite is defence in depth,
## not a replacement: unsafe methods are rejected unless the token matches and
## the Origin/Referer is the configured public origin.

{.feature: "assumeSync".}

import std/[result, strutils, times, uri]
import vessel
import stratus/http
import ./[cookies, crypto, http]

type
  CsrfConfig* = object
    cookie*: CookieConfig
    keys*: CookieKeys
    publicOrigin*: string
    headerName*: string
    fieldName*: string
    tokenLifetime*: Duration
    trustProxy*: bool

var kCsrfConfig = localKey[CsrfConfig]("anchor.csrf.config")
var kCsrfToken = localKey[string]("anchor.csrf.token")

proc addVaryCookie(r: var Response) =
  ## A page that renders or validates the CSRF token depends on the cookie;
  ## a shared cache must not serve another visitor's token.
  let current = r.headers.get("Vary")
  if current.len == 0:
    r.headers.setHeader("Vary", "Cookie")
  elif not toLowerAscii(current).contains("cookie"):
    r.headers.setHeader("Vary", current & ", Cookie")

func normalizeOrigin(s: string): string =
  var n = s.strip()
  while n.len > 0 and n[n.len - 1] == '/':
    n.setLen(n.len - 1)
  result = n

proc expectedOrigin(x: Exchange; cfg: CsrfConfig): string =
  if cfg.publicOrigin.len > 0:
    return normalizeOrigin(cfg.publicOrigin)
  let host = x.header("Host")
  if host.len == 0:
    return ""
  var scheme = "http"
  if cfg.trustProxy:
    let forwarded = x.header("X-Forwarded-Proto")
    if forwarded.len > 0:
      # Proxies append hop values: "https, http". The client-facing scheme is
      # the first one.
      let first = forwarded.split(',')[0].strip()
      if first.len > 0:
        scheme = toLowerAscii(first)
  result = scheme & "://" & host

proc formValue(body, name: string): string =
  for part in body.split('&'):
    let kv = part.split('=', maxsplit = 1)
    if kv.len == 2 and kv[0] == name:
      try:
        return decodeUrl(kv[1])
      except:
        return kv[1]
  result = ""

proc validPayload(payload: string; cfg: CsrfConfig): bool =
  let dot = payload.find('.')
  if dot <= 0:
    return false
  try:
    let issued = int64(parseInt(payload[0 ..< dot]))
    let now = toUnix(getTime())
    if issued > now + 60:
      return false
    result = now - issued <= inSeconds(cfg.tokenLifetime)
  except:
    result = false

proc issueToken(x: Exchange; cfg: CsrfConfig): string =
  case randomBytes(32)
  of Err(_):
    result = ""
  of Ok(rnd):
    let payload = $toUnix(getTime()) & "." & encodeB64(rnd)
    case signCookie(cfg.cookie.name, payload, cfg.keys)
    of Err(_):
      result = ""
    of Ok(token):
      x.setCookie(cookie(cfg.cookie, token))
      x.scope.bindLocal(kCsrfToken, token)
      result = token

proc csrfToken*(x: Exchange; cfg: CsrfConfig): string =
  ## The token to render in a form or expose to the client. Reuses the
  ## request's token if it is already valid.
  case x.scope.local(kCsrfToken)
  of Ok(t):
    return t
  of Err(_):
    discard
  let current = cookies(x).get(cfg.cookie.name)
  if current.len > 0:
    case openSignedCookie(cfg.cookie.name, current, cfg.keys)
    of Ok(payload):
      if validPayload(payload, cfg):
        x.scope.bindLocal(kCsrfToken, current)
        return current
    of Err(_):
      discard
  result = issueToken(x, cfg)

proc csrfToken*(x: Exchange): string =
  ## The token under the mounted middleware. Empty when CSRF is not mounted.
  case x.scope.local(kCsrfConfig)
  of Ok(cfg):
    result = csrfToken(x, cfg)
  of Err(_):
    result = ""

proc csrfValid*(x: Exchange; cfg: CsrfConfig): bool =
  let cookieValue = cookies(x).get(cfg.cookie.name)
  if cookieValue.len == 0:
    return false
  var supplied = x.header(cfg.headerName)
  if supplied.len == 0:
    supplied = x.header("X-CSRF-Token")
  if supplied.len == 0:
    supplied = formValue(x.bodyText(), cfg.fieldName)
  if supplied.len == 0:
    return false
  if not constEq(cookieValue, supplied):
    return false
  case openSignedCookie(cfg.cookie.name, cookieValue, cfg.keys)
  of Err(_):
    return false
  of Ok(payload):
    if not validPayload(payload, cfg):
      return false
  let expected = expectedOrigin(x, cfg)
  if expected.len == 0:
    return false
  let origin = x.header("Origin")
  if origin.len > 0:
    return normalizeOrigin(origin) == expected
  let referer = x.header("Referer")
  if referer.len > 0:
    return referer == expected or referer.startsWith(expected & "/")
  result = true

func csrfConfig*(keys: CookieKeys; publicOrigin: string;
                 cookieName = "XSRF-TOKEN"): CsrfConfig =
  ## Production defaults: Secure, not HttpOnly (the client must read it),
  ## SameSite=Lax, 24h lifetime.
  let lifetime = initDuration(hours = 24)
  CsrfConfig(
    cookie: CookieConfig(name: cookieName, path: "/", domain: "",
                         secure: true, httpOnly: false, sameSite: ssLax,
                         maxAge: int(inSeconds(lifetime))),
    keys: keys,
    publicOrigin: normalizeOrigin(publicOrigin),
    headerName: "X-XSRF-TOKEN",
    fieldName: "_csrf",
    tokenLifetime: lifetime,
    trustProxy: false)

func developmentCsrfConfig*(keys: CookieKeys;
                            publicOrigin = "http://localhost:8080"): CsrfConfig =
  var cfg = csrfConfig(keys, publicOrigin)
  cfg.cookie.secure = false
  cfg

func csrfMiddleware*(cfg: CsrfConfig): Middleware =
  ## Mount around the subtree that accepts forms or cookie-authenticated
  ## mutations. Safe methods get the cookie; unsafe methods must echo it and
  ## pass the Origin/Referer check.
  result = proc (next: Handler): Handler {.closure.} =
    result = proc (x: Exchange) {.passive, closure.} =
      x.scope.bindLocal(kCsrfConfig, cfg)
      let meth = x.methodName()
      if meth == "GET" or meth == "HEAD" or meth == "OPTIONS":
        discard csrfToken(x)
        next(x)
      elif csrfValid(x, cfg):
        next(x)
      else:
        x.fail(forbidden("csrf"))
      if x.isAnswered:
        addVaryCookie(x.pending)

proc validateCsrfConfig*(cfg: CsrfConfig): Result[bool, CookieError] =
  if cfg.publicOrigin.len == 0:
    return err[bool, CookieError](
      cookieError(cePrefix, "csrf requires a public origin"))
  if inSeconds(cfg.tokenLifetime) <= 0:
    return err[bool, CookieError](
      cookieError(ceSameSite, "csrf token lifetime must be positive"))
  if cfg.publicOrigin.startsWith("https://") and not cfg.cookie.secure:
    return err[bool, CookieError](
      cookieError(ceSameSite, "https origin requires a Secure csrf cookie"))
  case validateCookieConfig(cfg.cookie)
  of Err(e):
    result = err[bool, CookieError](e)
  of Ok(_):
    result = validateKeys(cfg.keys)
