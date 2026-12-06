## anchor/cookies — cookie values, parsing and RFC 6265 serialization.
##
## Core module: std only. The HTTP adapter is anchor/http.

import std/[options, result, strutils, times]
import std/cookies as stdcookies

type
  SameSite* = enum
    ssDefault
    ssNone
    ssLax
    ssStrict

  Cookie* = object
    ## A cookie value plus the attributes it should be sent with.
    name*: string
    value*: string
    path*: string
    domain*: string
    expires*: Option[Time]
    maxAge*: int
    secure*: bool
    httpOnly*: bool
    sameSite*: SameSite

  CookieConfig* = object
    ## Defaults for one cookie name.
    name*: string
    path*: string
    domain*: string
    secure*: bool
    httpOnly*: bool
    sameSite*: SameSite
    maxAge*: int

  Cookies* = object
    ## The cookies of one request, in header order. A duplicate name is kept;
    ## `get` answers the last one, matching the table semantics of
    ## std/cookies.
    items*: seq[(string, string)]

  CookieKeys* = object
    ## A current key plus older keys that remain valid for verification.
    current*: seq[byte]
    previous*: seq[seq[byte]]

  CookieErrorKind* = enum
    ceInvalidName
    ceInvalidValue
    ceInvalidPath
    ceInvalidDomain
    cePrefix
    ceSameSite
    ceTampered
    ceMalformed
    ceKey
    ceRandom
    ceTooLarge

  CookieError* = object
    ## Why a cookie could not be validated, parsed or authenticated.
    kind*: CookieErrorKind
    detail*: string

func cookieError*(errKind: CookieErrorKind; detail: string): CookieError =
  CookieError(kind: errKind, detail: detail)

# --------------------------------------------------------------- validity --

func isTokenChar(c: char): bool =
  ## RFC 6265 token: the characters a cookie name may use.
  case c
  of 'a'..'z', 'A'..'Z', '0'..'9':
    result = true
  of '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`',
     '|', '~':
    result = true
  else:
    result = false

func validName(name: string): bool =
  if name.len == 0:
    return false
  var i = 0
  while i < name.len:
    if not isTokenChar(name[i]):
      return false
    inc i
  result = true

func validValue(value: string): bool =
  ## RFC 6265 cookie-octet: printable US-ASCII except DQUOTE, comma,
  ## semicolon and backslash.
  var i = 0
  while i < value.len:
    let c = value[i]
    if ord(c) < 0x21 or ord(c) > 0x7e:
      return false
    if c == '"' or c == ',' or c == ';' or c == '\\':
      return false
    inc i
  result = true

func validPath(path: string): bool =
  ## An empty path means "omit Path". A present path must be absolute and
  ## cannot contain a separator or a control character (header injection).
  if path.len == 0:
    return true
  if path[0] != '/':
    return false
  var i = 0
  while i < path.len:
    let c = path[i]
    if ord(c) < 0x21 or ord(c) > 0x7e or c == ';':
      return false
    inc i
  result = true

func validDomain(domain: string): bool =
  ## An empty domain means "host-only". Otherwise accept a DNS name (or a
  ## literal IPv4) and reject separators, spaces and control characters.
  if domain.len == 0:
    return true
  var i = 0
  if domain[0] == '.':
    inc i
  if i >= domain.len:
    return false
  while i < domain.len:
    let c = domain[i]
    if not (c in {'a'..'z', 'A'..'Z', '0'..'9', '-', '.', '_'}):
      return false
    inc i
  result = true

func toStdSameSite(s: SameSite): stdcookies.SameSite =
  case s
  of ssDefault: stdcookies.Default
  of ssNone: stdcookies.None
  of ssLax: stdcookies.Lax
  of ssStrict: stdcookies.Strict

proc validateCookie*(c: Cookie): Result[bool, CookieError] =
  ## Structural validation before serialization. A malformed cookie is a
  ## programming error, not a request outcome.
  if not validName(c.name):
    return err[bool, CookieError](cookieError(ceInvalidName, c.name))
  if not validValue(c.value):
    return err[bool, CookieError](cookieError(ceInvalidValue, c.name))
  if not validPath(c.path):
    return err[bool, CookieError](
      cookieError(ceInvalidPath, c.name & " path: " & c.path))
  if not validDomain(c.domain):
    return err[bool, CookieError](
      cookieError(ceInvalidDomain, c.name & " domain: " & c.domain))
  if c.sameSite == ssNone and not c.secure:
    return err[bool, CookieError](
      cookieError(ceSameSite, "SameSite=None requires Secure"))
  if c.name.startsWith("__Host-"):
    if not c.secure or c.path != "/" or c.domain.len > 0:
      return err[bool, CookieError](
        cookieError(cePrefix, "__Host- requires Secure, Path=/ and no Domain"))
  elif c.name.startsWith("__Secure-"):
    if not c.secure:
      return err[bool, CookieError](
        cookieError(cePrefix, "__Secure- requires Secure"))
  result = ok[bool, CookieError](true)

# ---------------------------------------------------------------- parsing --

func parseCookies*(header: string): Cookies =
  ## Parse a `Cookie` request header. Names are case-sensitive, as RFC 6265
  ## requires. A value is kept verbatim; quotes are not unescaped.
  result = Cookies(items: @[])
  var i = 0
  while i < header.len:
    while i < header.len and (header[i] == ' ' or header[i] == '\t'):
      inc i
    let start = i
    while i < header.len and header[i] != ';':
      inc i
    var stop = i
    while stop > start and (header[stop - 1] == ' ' or header[stop - 1] == '\t'):
      dec stop
    if stop > start:
      let part = header[start ..< stop]
      let eq = part.find('=')
      if eq > 0:
        let name = part[0 ..< eq].strip()
        let value = part[eq + 1 ..< part.len].strip()
        if validName(name):
          result.items.add (name, value)
    if i < header.len and header[i] == ';':
      inc i

func get*(c: Cookies; name: string): string =
  ## The last value for `name`, or `""`.
  var i = c.items.len - 1
  while i >= 0:
    if c.items[i][0] == name:
      return c.items[i][1]
    dec i
  result = ""

func all*(c: Cookies; name: string): seq[string] =
  ## Every value for `name`, in header order.
  result = @[]
  var i = 0
  while i < c.items.len:
    if c.items[i][0] == name:
      result.add c.items[i][1]
    inc i

func has*(c: Cookies; name: string): bool =
  ## Whether the name is present, even when its value is empty.
  var i = 0
  while i < c.items.len:
    if c.items[i][0] == name:
      return true
    inc i
  result = false

func len*(c: Cookies): int =
  result = c.items.len

# ---------------------------------------------------------- serialization --

proc serialize*(c: Cookie): Result[string, CookieError] =
  ## The value of a `Set-Cookie` header, without the header name.
  case validateCookie(c)
  of Err(e):
    return err[string, CookieError](e)
  of Ok(_):
    var maxAge = none[int]()
    if c.maxAge != 0:
      maxAge = some(c.maxAge)
    let ss = toStdSameSite(c.sameSite)
    var raw = ""
    if c.expires.isSome:
      raw = stdcookies.setCookie(
        c.name, c.value, c.expires.unsafeGet, c.domain, c.path,
        true, c.secure, c.httpOnly, maxAge, ss)
    else:
      raw = stdcookies.setCookie(
        c.name, c.value, c.domain, c.path, "",
        true, c.secure, c.httpOnly, maxAge, ss)
    if raw.len > 4096:
      result = err[string, CookieError](
        cookieError(ceTooLarge, "cookie exceeds 4096 bytes"))
    else:
      result = ok[string, CookieError](raw)

# --------------------------------------------------------------- defaults --

func productionCookieConfig*(name = "__Host-sid"): CookieConfig =
  ## Secure defaults for a cookie that authenticates a session.
  CookieConfig(name: name, path: "/", domain: "", secure: true,
               httpOnly: true, sameSite: ssLax, maxAge: 0)

func developmentCookieConfig*(name = "sid"): CookieConfig =
  ## The same policy without Secure, for http://localhost.
  CookieConfig(name: name, path: "/", domain: "", secure: false,
               httpOnly: true, sameSite: ssLax, maxAge: 0)

proc validateCookieConfig*(cfg: CookieConfig): Result[bool, CookieError] =
  ## Validate the attributes a config will apply to every value.
  result = validateCookie(cookie(cfg, "x"))

func cookie*(cfg: CookieConfig; value: string): Cookie =
  Cookie(name: cfg.name, value: value, path: cfg.path, domain: cfg.domain,
         maxAge: cfg.maxAge, secure: cfg.secure, httpOnly: cfg.httpOnly,
         sameSite: cfg.sameSite)

func withExpiry*(c: Cookie; at: Time; maxAge = 0): Cookie =
  result = c
  result.expires = some(at)
  if maxAge != 0:
    result.maxAge = maxAge
