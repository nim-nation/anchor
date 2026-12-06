## Parse and serialize cookies without HTTP.
##
##   nimony c -r examples/parse_cookies.nim

import std/[result, syncio, times]
import anchor/cookies

let jar = parseCookies("theme=dark; sid=abc; empty=; theme=light")
echo "count=", jar.len()
echo "theme=", jar.get("theme")
echo "all(theme)=", jar.all("theme").len
echo "has(empty)=", jar.has("empty")

let cfg = productionCookieConfig("__Host-sid")
let c = withExpiry(cookie(cfg, "abc"), fromUnix(1_800_000_000), maxAge = 3600)
case serialize(c)
of Ok(header): echo header
of Err(e): echo "serialize: ", e.detail