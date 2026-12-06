# anchor — diseño

`anchor` es el paquete de cookies. No sabe qué es una sesión ni un usuario.
Su trabajo es convertir valores en cabeceras `Set-Cookie`, leer `Cookie`, y
autenticar/cifrar valores cuando la aplicación lo pide.

## Capas

```text
anchor/cookies.nim   valores + parsing + RFC 6265
anchor/crypto.nim    HMAC-SHA256 y ChaCha20-Poly1305, key ring
anchor/keys.nim      material desde variables de entorno
anchor/http.nim      adapter Stratus: cookies(x), setCookie, deleteCookie
anchor/csrf.nim      doble-submit firmado + Origin/Referer
```

`cookies`, `crypto` y `keys` son std puro. `http` y `csrf` son la única parte
que conoce `Exchange`, `Response`, `Headers` y `LocalKey`.

## Valores

`Cookie` es un valor: nombre, valor, `Path`, `Domain`, `Expires`, `Max-Age`,
`Secure`, `HttpOnly`, `SameSite`. `CookieConfig` agrupa los atributos que se
repiten. `Cookies` es la lista de pares de una request; `get` devuelve el
último duplicado, `all` devuelve todos.

`serialize` valida antes de serializar:

- nombre: token RFC 6265;
- valor: cookie-octet (sin `;`, `,`, comillas, barra invertida ni controles);
- `Path`: vacío u absoluto (empieza con `/`), sin `;` ni controles;
- `Domain`: vacío o nombre DNS/IPv4, sin `;`, espacios ni controles;
- `SameSite=None` exige `Secure`;
- `__Host-` exige `Secure`, `Path=/` y `Domain` vacío;
- `__Secure-` exige `Secure`;
- el resultado no puede superar 4096 bytes.

El formato de fecha lo sigue resolviendo `std/cookies`; `anchor` no duplica
una segunda gramática de fechas.

## Serialización y respuesta

`setCookie(x, c)` agrega una cabecera `Set-Cookie` a `x.pending`. Stratus
mergea las cabeceras de `pending` en la respuesta terminal, así que el
handler puede llamar `setCookie` antes de `respond`. Un cookie inválido no se
manda a medias: se responde 500.

## Firmado y cifrado

- Firmado: `v1.<payload_b64url>.<mac_b64url>`, HMAC-SHA256 sobre
  `nombre + "\0" + input`. El nombre entra en el MAC para que un token no se
  pueda reusar bajo otra cookie.
- Cifrado: `v1.<nonce_b64url>.<cipher_b64url>.<tag_b64url>`,
  ChaCha20-Poly1305 con nonce aleatorio de 12 bytes y AAD con el nombre.
- Las claves se derivan del material raíz con HMAC y etiquetas fijas
  (`anchor.sign.v1`, `anchor.seal.v1`); no se reutilizan bytes para dos usos.
- El key ring firma/sella con `current` y verifica/abre con `current` y luego
  `previous`.
- La comparación del MAC es constant-time.

## CSRF

El token es una cookie firmada, no HttpOnly, con el mismo valor que el cliente
debe repetir en `X-XSRF-TOKEN` o en el campo `_csrf`.

- Métodos seguros: se reutiliza el token válido o se emite uno nuevo, y se
  cachea en el scope de la request.
- Métodos unsafe: se exige token igual a la cookie, firma válida, timestamp
  dentro de `tokenLifetime`, y `Origin`/`Referer` igual a `publicOrigin`.
  También se acepta `X-CSRF-Token` como alias de `X-XSRF-TOKEN`.
- Toda respuesta del middleware agrega `Vary: Cookie` (preservando tokens
  existentes): la página puede contener el token.
- Si no hay `Origin` ni `Referer` (curl, tests), el token válido alcanza.
- `publicOrigin` es obligatorio en producción; `trustProxy` habilita
  `X-Forwarded-Proto` (se usa el primer valor de la lista) para derivar el
  origen.
- La cookie CSRF usa `SameSite=Lax` y `Secure` en producción. `SameSite` es
  defensa en profundidad; no reemplaza al token.

## Límites

- No hay cookie-store de sesión: eso es `helm`.
- No se parsean valores entre comillas ni `Expires` de entrada; el foco es el
  header que manda el navegador.
- No hay `Partitioned`/CHIPS, `Priority` ni cookies chunked. Están en el
  roadmap.
- La rotación de claves es por configuración (env); no hay CLI todavía.