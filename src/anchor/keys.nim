## anchor/keys — cookie key material from the environment.
##
## A production deployment supplies at least one 32-byte key. The value may be
## hex or base64url. Older keys are accepted for verification so a key can be
## rotated without invalidating outstanding signed/CSRF cookies.

import std/[envvars, result, strutils]
import ./[cookies, crypto]

proc decodeKey(s: string): seq[byte] =
  let text = s.strip()
  if text.len == 0:
    return @[]
  case hexDecode(text)
  of Ok(b):
    result = b
  of Err(_):
    result = bytesOf(decodeB64(text))

proc keysFromEnv*(currentVar = "ANCHOR_COOKIE_KEY";
                  oldVar = "ANCHOR_COOKIE_KEYS_OLD"): CookieKeys =
  ## Read `currentVar` and a comma-separated `oldVar`. Empty values are
  ## skipped; validation is the caller's job (`validateKeys`).
  let current = decodeKey(getEnv(currentVar))
  var previous: seq[seq[byte]] = @[]
  let olds = getEnv(oldVar)
  if olds.len > 0:
    for part in olds.split(','):
      let k = decodeKey(part)
      if k.len > 0:
        previous.add k
  result = CookieKeys(current: current, previous: previous)

proc requireKeys*(keys: CookieKeys): CookieKeys {.raises.} =
  ## Fail startup when no usable key is configured.
  case validateKeys(keys)
  of Ok(_): result = keys
  of Err(e): raise ValueError

proc requireKeysFromEnv*(): CookieKeys {.raises.} =
  result = requireKeys(keysFromEnv())
