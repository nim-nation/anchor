# anchor

Cookies para Nimony. `anchor` parsea el header `Cookie`, serializa valores
`Set-Cookie` con atributos RFC 6265, firma y cifra valores de cookie, y
provee el middleware CSRF double-submit.

Es un paquete aparte que depende de `stratus` para el adapter HTTP. Nunca
conoce sesiones ni auth; `helm` (sesiones) y el paquete de auth lo consumen.

```nim
import stratus
import anchor

proc remember(x: Exchange) {.passive.} =
  let jar = cookies(x)
  let theme = jar.get("theme")
  x.setCookie(Cookie(name: "theme", value: "dark", path: "/",
                     secure: true, httpOnly: true, sameSite: ssLax))
  x.respond(text(theme))
```

## Layout

```
src/anchor.nim            umbrella: cookies + crypto + keys + http + csrf
src/anchor/cookies.nim    Cookie, Cookies, CookieConfig, parse/serialize
src/anchor/crypto.nim     HMAC sign, ChaCha20-Poly1305 seal, key rings
src/anchor/keys.nim       keysFromEnv
src/anchor/http.nim       cookies(x), setCookie, deleteCookie
src/anchor/csrf.nim       double-submit + Origin/Referer

examples/                 # parseo, firmado, sellado, server y CSRF
```

## Defaults de seguridad

`productionCookieConfig()` es Secure, HttpOnly, `SameSite=Lax`, Path=/ y
usa un nombre `__Host-`. `developmentCookieConfig()` solo apaga Secure para
`http://localhost`.

CSRF usa una cookie firmada, no HttpOnly, `XSRF-TOKEN`, y el mismo token en
`X-XSRF-TOKEN` (o `X-CSRF-Token`, o `_csrf` en formularios). SameSite es
defensa en profundidad, no un reemplazo del token. Las respuestas del
middleware agregan `Vary: Cookie` para que un cache compartido no mezcle
tokens.

## Ejemplos

`examples/` tiene piezas standalone: parseo, firmado, sellado, el adapter
HTTP y CSRF. Ver [examples/README.md](examples/README.md).

## Tests

```sh
NIMONY=$HOME/Development/projects/nimony-src/bin/nimony ./ci/check.sh
```

`ci/check.sh` compila todos los ejemplos y corre la integración de los
servidores de cookies y CSRF.

El core std-only se puede usar sin Stratus:

```nim
import anchor/cookies
import anchor/crypto
```

Ver [docs/design.md](docs/design.md), [docs/security.md](docs/security.md),
[docs/roadmap.md](docs/roadmap.md) y
[docs/enhancements/testing.md](docs/enhancements/testing.md) (fuzzing
tentativo del parser).
