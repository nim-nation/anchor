## Sign, verify, tamper and rotate a cookie value.
##
##   nimony c -r examples/sign_cookie.nim

import std/[result, syncio]
import anchor/[cookies, crypto]

proc key(seed: int): seq[byte] =
  result = newSeq[byte](32)
  var i = 0
  while i < 32:
    result[i] = byte(seed + i)
    inc i

case newCookieKeys(key(1))
of Err(e): echo "keys: ", e.detail
of Ok(oldKeys):
  case signCookie("prefs", "dark", oldKeys)
  of Err(e): echo "sign: ", e.detail
  of Ok(signed):
    echo "signed=", signed

    # The old key still verifies after rotation.
    case newCookieKeys(key(100), @[key(1)])
    of Err(e): echo "rotated keys: ", e.detail
    of Ok(rotated):
      case openSignedCookie("prefs", signed, rotated)
      of Ok(value): echo "opened=", value
      of Err(e): echo "open: ", e.detail

      # A single changed byte must not authenticate.
      var tampered = signed
      let at = tampered.len - 1
      if tampered[at] == 'A':
        tampered[at] = 'B'
      else:
        tampered[at] = 'A'
      case openSignedCookie("prefs", tampered, rotated)
      of Ok(_): echo "BROKEN: tampered cookie accepted"
      of Err(e): echo "tampered=", e.kind