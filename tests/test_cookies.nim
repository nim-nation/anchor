import std/[assertions, options, result, strutils, syncio, times]
import anchor/cookies
import ./harness

# Parsing keeps duplicates and answers the last one.
let jar = parseCookies("a=1; b=two; a=3; empty=")
eqInt(jar.len(), 4, "four cookies")
eqStr(jar.get("a"), "3", "last duplicate wins")
eqStr(jar.get("b"), "two", "plain value")
eqStr(jar.get("missing"), "", "missing value")
eqBool(jar.has("b"), true, "has present")
eqBool(jar.has("empty"), true, "has present with an empty value")
eqBool(jar.has("missing"), false, "has absent")
eqInt(jar.all("a").len, 2, "all keeps duplicates")

# Invalid names are dropped, not stored.
let dirty = parseCookies("bad name=x; good=y")
eqStr(dirty.get("bad name"), "", "invalid name dropped")
eqStr(dirty.get("good"), "y", "valid name kept")

# Serialization carries the attributes.
let c = Cookie(name: "sid", value: "abc", path: "/", secure: true,
               httpOnly: true, sameSite: ssLax)
case serialize(c)
of Err(e):
  raiseAssert("serialize failed: " & e.detail)
of Ok(v):
  check(v.startsWith("sid=abc"), "value first")
  check(v.contains("Path=/"), "path")
  check(v.contains("Secure"), "secure")
  check(v.contains("HttpOnly"), "httpOnly")
  check(v.contains("SameSite=Lax"), "sameSite")

# SameSite=None without Secure is rejected.
let noneInsecure = Cookie(name: "x", value: "1", sameSite: ssNone)
case serialize(noneInsecure)
of Ok(_): raiseAssert("SameSite=None without Secure must fail")
of Err(e): eqInt(ord(e.kind), ord(ceSameSite), "None requires Secure")

# __Host- needs Secure, Path=/ and no Domain.
let hostBad = Cookie(name: "__Host-x", value: "1", secure: true)
case serialize(hostBad)
of Ok(_): raiseAssert("__Host- without Path=/ must fail")
of Err(e): eqInt(ord(e.kind), ord(cePrefix), "host prefix")

# A semicolon in the value would split the header.
let badValue = Cookie(name: "x", value: "a;b")
case serialize(badValue)
of Ok(_): raiseAssert("semicolon value must fail")
of Err(e): eqInt(ord(e.kind), ord(ceInvalidValue), "invalid value")

# Path and Domain are validated: a CRLF or ';' would inject a header.
let badPath = Cookie(name: "x", value: "1", path: "/x; HttpOnly")
case serialize(badPath)
of Ok(_): raiseAssert("semicolon path accepted")
of Err(e): eqInt(ord(e.kind), ord(ceInvalidPath), "invalid path")
let injectedPath = Cookie(name: "x", value: "1", path: "/x\r\nX-Evil: 1")
case serialize(injectedPath)
of Ok(_): raiseAssert("CRLF path accepted")
of Err(e): eqInt(ord(e.kind), ord(ceInvalidPath), "CRLF path rejected")
let relativePath = Cookie(name: "x", value: "1", path: "relative")
case serialize(relativePath)
of Ok(_): raiseAssert("relative path accepted")
of Err(e): eqInt(ord(e.kind), ord(ceInvalidPath), "relative path rejected")
let badDomain = Cookie(name: "x", value: "1", domain: "x; Secure")
case serialize(badDomain)
of Ok(_): raiseAssert("semicolon domain accepted")
of Err(e): eqInt(ord(e.kind), ord(ceInvalidDomain), "invalid domain")
let injectedDomain = Cookie(name: "x", value: "1", domain: "x\r\nY: 1")
case serialize(injectedDomain)
of Ok(_): raiseAssert("CRLF domain accepted")
of Err(e): eqInt(ord(e.kind), ord(ceInvalidDomain), "CRLF domain rejected")

# Oversized cookies are rejected instead of being silently dropped by a browser.
var huge = ""
var hi = 0
while hi < 4096:
  huge.add 'a'
  inc hi
let oversized = Cookie(name: "x", value: huge)
case serialize(oversized)
of Ok(_): raiseAssert("oversized cookie accepted")
of Err(e): eqInt(ord(e.kind), ord(ceTooLarge), "oversized rejected")

# Defaults are production-safe.
let prod = productionCookieConfig()
eqStr(prod.name, "__Host-sid", "production name")
eqBool(prod.secure, true, "production secure")
eqBool(prod.httpOnly, true, "production httpOnly")
eqInt(ord(prod.sameSite), ord(ssLax), "production sameSite")
let dev = developmentCookieConfig()
eqBool(dev.secure, false, "development not secure")

# Expiry is rendered.
var expiring = Cookie(name: "sid", value: "x", path: "/", secure: true)
expiring.expires = some(fromUnix(0))
case serialize(expiring)
of Ok(v): check(v.contains("Expires="), "expiry rendered")
of Err(e): raiseAssert("expiry failed: " & e.detail)

finish()