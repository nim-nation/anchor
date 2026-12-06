## Seal and open a confidential cookie value.
##
##   nimony c -r examples/seal_cookie.nim

import std/[result, syncio]
import anchor/[cookies, crypto]

var raw = newSeq[byte](32)
var i = 0
while i < 32:
  raw[i] = byte(i + 1)
  inc i

case newCookieKeys(raw)
of Err(e): echo "keys: ", e.detail
of Ok(keys):
  case sealCookie("prefs", "theme=dark&lang=es", keys)
  of Err(e): echo "seal: ", e.detail
  of Ok(sealed):
    echo "sealed=", sealed
    case openSealedCookie("prefs", sealed, keys)
    of Ok(value): echo "opened=", value
    of Err(e): echo "open: ", e.detail
    # The cookie name is authenticated as AAD.
    case openSealedCookie("other", sealed, keys)
    of Ok(_): echo "BROKEN: name was not authenticated"
    of Err(e): echo "wrong-name=", e.kind