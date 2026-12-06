import std/[assertions, result, strutils, syncio]
import anchor/[cookies, crypto]
import ./harness

# 32 bytes of material.
var raw = newSeq[byte](32)
var i = 0
while i < 32:
  raw[i] = byte(i + 1)
  inc i

case newCookieKeys(raw)
of Err(e): raiseAssert("keys failed: " & e.detail)
of Ok(keys):
  case signCookie("sid", "hello", keys)
  of Err(e): raiseAssert("sign failed: " & e.detail)
  of Ok(signed):
    check(not signed.contains("="), "base64url has no padding")
    case openSignedCookie("sid", signed, keys)
    of Ok(v): eqStr(v, "hello", "signed roundtrip")
    of Err(e): raiseAssert("open failed: " & e.detail)
    var tampered = signed
    if tampered[tampered.len - 1] == 'A':
      tampered[tampered.len - 1] = 'B'
    else:
      tampered[tampered.len - 1] = 'A'
    case openSignedCookie("sid", tampered, keys)
    of Ok(_): raiseAssert("tampered signed cookie accepted")
    of Err(e): eqInt(ord(e.kind), ord(ceTampered), "tampered is rejected")
    case openSignedCookie("other", signed, keys)
    of Ok(_): raiseAssert("name is not authenticated")
    of Err(_): discard

  case sealCookie("sid", "secret", keys)
  of Err(e): raiseAssert("seal failed: " & e.detail)
  of Ok(sealed):
    case openSealedCookie("sid", sealed, keys)
    of Ok(v): eqStr(v, "secret", "sealed roundtrip")
    of Err(e): raiseAssert("open seal failed: " & e.detail)
    var tampered = sealed
    let pos = tampered.len - 2
    if tampered[pos] == 'A':
      tampered[pos] = 'B'
    else:
      tampered[pos] = 'A'
    case openSealedCookie("sid", tampered, keys)
    of Ok(_): raiseAssert("tampered sealed cookie accepted")
    of Err(_): discard
    case openSealedCookie("sid", sealed, CookieKeys())
    of Ok(_): raiseAssert("sealed cookie opened without keys")
    of Err(e): eqInt(ord(e.kind), ord(ceKey), "no key for sealed cookie")

# Rotation: sign with the old key, verify with new-current + old-previous.
var raw2 = newSeq[byte](32)
i = 0
while i < 32:
  raw2[i] = byte(100 + i)
  inc i
case newCookieKeys(raw)
of Err(_): raiseAssert("old keys")
of Ok(oldKeys):
  case signCookie("sid", "rotate", oldKeys)
  of Err(_): raiseAssert("old sign")
  of Ok(signed):
    case newCookieKeys(raw2, @[raw])
    of Err(e): raiseAssert("rotated keys: " & e.detail)
    of Ok(rotated):
      case openSignedCookie("sid", signed, rotated)
      of Ok(v): eqStr(v, "rotate", "old key still verifies")
      of Err(e): raiseAssert("rotation failed: " & e.detail)
      case signCookie("sid", "new", rotated)
      of Err(_): raiseAssert("new sign")
      of Ok(newSigned):
        case openSignedCookie("sid", newSigned, rotated)
        of Ok(v): eqStr(v, "new", "new key verifies")
        of Err(e): raiseAssert("new key failed: " & e.detail)

case newCookieKeys(@[1'u8, 2'u8])
of Ok(_): raiseAssert("short key accepted")
of Err(e): eqInt(ord(e.kind), ord(ceKey), "short key rejected")

# Hex helpers used by keysFromEnv.
case hexDecode("0102ff")
of Ok(b):
  eqInt(b.len, 3, "hex length")
  eqInt(int(b[0]), 1, "hex byte 0")
  eqInt(int(b[2]), 255, "hex byte 2")
of Err(e): raiseAssert("hex decode: " & e.detail)
case hexDecode("zz")
of Ok(_): raiseAssert("bad hex accepted")
of Err(e): eqInt(ord(e.kind), ord(ceKey), "bad hex rejected")
eqStr(hexEncode(@[1'u8, 2'u8, 255'u8]), "0102ff", "hex encode")

case randomBytes(23)
of Ok(b): eqInt(b.len, 23, "random length")
of Err(e): raiseAssert("random failed: " & e.detail)

finish()