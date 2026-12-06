## anchor/crypto — signed and sealed cookie values.
##
## Core module: std only. HMAC-SHA256 authenticates, ChaCha20-Poly1305 keeps
## the value confidential, and the cookie name is always authenticated so a
## token cannot be replayed under another name.

import std/[base64, result, strutils]
import std/crypto/[hmac, sha2, chacha20poly1305, sysrand]
import ./cookies

func bytesOf*(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  var i = 0
  while i < s.len:
    result[i] = byte(s[i])
    inc i

func stringOf*(b: openArray[byte]): string =
  result = newStringOfCap(b.len)
  var i = 0
  while i < b.len:
    result.add char(b[i])
    inc i

func encodeB64*(b: openArray[byte]): string =
  ## URL-safe base64 without padding, which is safe in a cookie value.
  result = base64.encode(b, safe = true)
  while result.len > 0 and result[result.len - 1] == '=':
    result.setLen(result.len - 1)

func encodeB64*(s: string): string =
  encodeB64(bytesOf(s))

func decodeB64*(s: string): string =
  ## The std decoder ignores padding and whitespace; callers authenticate
  ## the encoded spelling before decoding it.
  result = base64.decode(s)

func constEq*(a, b: string): bool =
  if a.len != b.len:
    return false
  var acc = 0'u8
  var i = 0
  while i < a.len:
    acc = acc or (byte(a[i]) xor byte(b[i]))
    inc i
  result = acc == 0'u8

# -------------------------------------------------------------------- keys --

func hexVal(c: char): int =
  case c
  of '0'..'9': ord(c) - ord('0')
  of 'a'..'f': ord(c) - ord('a') + 10
  of 'A'..'F': ord(c) - ord('A') + 10
  else: -1

func hexEncode*(b: openArray[byte]): string =
  const digits = "0123456789abcdef"
  result = newStringOfCap(b.len * 2)
  var i = 0
  while i < b.len:
    result.add digits[int(b[i]) shr 4]
    result.add digits[int(b[i]) and 15]
    inc i

proc hexDecode*(s: string): Result[seq[byte], CookieError] =
  if s.len mod 2 != 0:
    return err[seq[byte], CookieError](
      cookieError(ceKey, "hex key has an odd length"))
  var buf = newSeq[byte](s.len div 2)
  var i = 0
  var j = 0
  while i < s.len:
    let hi = hexVal(s[i])
    let lo = hexVal(s[i + 1])
    if hi < 0 or lo < 0:
      return err[seq[byte], CookieError](
        cookieError(ceKey, "key is not hex"))
    buf[j] = byte(hi * 16 + lo)
    i += 2
    inc j
  result = ok[seq[byte], CookieError](buf)

proc validateKeys*(keys: CookieKeys): Result[bool, CookieError] =
  if keys.current.len < 32:
    return err[bool, CookieError](
      cookieError(ceKey, "cookie key must be at least 32 bytes"))
  var i = 0
  while i < keys.previous.len:
    if keys.previous[i].len < 32:
      return err[bool, CookieError](
        cookieError(ceKey, "previous cookie key must be at least 32 bytes"))
    inc i
  result = ok[bool, CookieError](true)

proc newCookieKeys*(current: seq[byte];
                    previous: seq[seq[byte]] = @[]): Result[CookieKeys, CookieError] =
  let keys = CookieKeys(current: current, previous: previous)
  case validateKeys(keys)
  of Err(e):
    result = err[CookieKeys, CookieError](e)
  of Ok(_):
    result = ok[CookieKeys, CookieError](keys)

func keyList(keys: CookieKeys): seq[seq[byte]] =
  result = @[]
  if keys.current.len > 0:
    result.add keys.current
  var i = 0
  while i < keys.previous.len:
    if keys.previous[i].len > 0:
      result.add keys.previous[i]
    inc i

func derivedKey(key: seq[byte]; label: string): ChaChaKey =
  ## Separate HMAC and AEAD keys from the same root material. The label is
  ## fixed per purpose; a cookie is never signed and sealed with the same
  ## key bytes.
  let d = hmacSha256(key, bytesOf(label))
  result = d

# ----------------------------------------------------------------- signed --

proc signCookie*(name, value: string; keys: CookieKeys): Result[string, CookieError] =
  case validateKeys(keys)
  of Err(e):
    return err[string, CookieError](e)
  of Ok(_):
    let payload = encodeB64(value)
    let input = "v1." & payload
    let mac = hmacSha256(derivedKey(keys.current, "anchor.sign.v1"),
                         bytesOf(name & "\0" & input))
    result = ok[string, CookieError](input & "." & encodeB64(mac))

proc openSignedCookie*(name, raw: string;
                       keys: CookieKeys): Result[string, CookieError] =
  let parts = raw.split('.')
  if parts.len != 3 or parts[0] != "v1":
    return err[string, CookieError](
      cookieError(ceMalformed, "signed cookie must be v1.payload.mac"))
  let input = parts[0] & "." & parts[1]
  let expectedInput = name & "\0" & input
  var tried = false
  var ks = keyList(keys)
  var i = 0
  while i < ks.len:
    let mac = hmacSha256(derivedKey(ks[i], "anchor.sign.v1"),
                         bytesOf(expectedInput))
    tried = true
    if constEq(encodeB64(mac), parts[2]):
      return ok[string, CookieError](decodeB64(parts[1]))
    inc i
  if not tried:
    return err[string, CookieError](
      cookieError(ceKey, "no cookie key configured"))
  result = err[string, CookieError](
    cookieError(ceTampered, "signed cookie does not authenticate"))

# ----------------------------------------------------------------- sealed --

proc sealCookie*(name, value: string; keys: CookieKeys): Result[string, CookieError] =
  case validateKeys(keys)
  of Err(e):
    return err[string, CookieError](e)
  of Ok(_):
    var nonce = default(ChaChaNonce)
    if not urandom(nonce):
      return err[string, CookieError](
        cookieError(ceRandom, "the system CSPRNG failed"))
    var data = bytesOf(value)
    let key = derivedKey(keys.current, "anchor.seal.v1")
    let tag = chacha20Poly1305Seal(key, nonce, bytesOf(name & "\0v1"), data)
    result = ok[string, CookieError](
      "v1." & encodeB64(nonce) & "." & encodeB64(data) & "." & encodeB64(tag))

proc openSealedCookie*(name, raw: string;
                       keys: CookieKeys): Result[string, CookieError] =
  let parts = raw.split('.')
  if parts.len != 4 or parts[0] != "v1":
    return err[string, CookieError](
      cookieError(ceMalformed, "sealed cookie must be v1.nonce.cipher.tag"))
  let nonceText = decodeB64(parts[1])
  if nonceText.len != 12:
    return err[string, CookieError](
      cookieError(ceMalformed, "sealed cookie nonce is not 12 bytes"))
  var nonce = default(ChaChaNonce)
  var i = 0
  while i < 12:
    nonce[i] = byte(nonceText[i])
    inc i
  let cipher = bytesOf(decodeB64(parts[2]))
  let tag = bytesOf(decodeB64(parts[3]))
  if tag.len != 16:
    return err[string, CookieError](
      cookieError(ceMalformed, "sealed cookie tag is not 16 bytes"))
  var ks = keyList(keys)
  if ks.len == 0:
    return err[string, CookieError](
      cookieError(ceKey, "no cookie key configured"))
  i = 0
  while i < ks.len:
    var data = cipher
    let key = derivedKey(ks[i], "anchor.seal.v1")
    if chacha20Poly1305Open(key, nonce, bytesOf(name & "\0v1"), data, tag):
      return ok[string, CookieError](stringOf(data))
    inc i
  result = err[string, CookieError](
    cookieError(ceTampered, "sealed cookie does not authenticate"))

proc randomBytes*(n: int): Result[seq[byte], CookieError] =
  var b = newSeq[byte](n)
  if not urandom(b):
    return err[seq[byte], CookieError](
      cookieError(ceRandom, "the system CSPRNG failed"))
  result = ok[seq[byte], CookieError](b)
