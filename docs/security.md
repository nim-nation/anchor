# anchor — seguridad

## Defaults

`productionCookieConfig()`:

- `Secure=true`, `HttpOnly=true`, `SameSite=Lax`, `Path=/`.
- `Domain` vacío.
- Nombre `__Host-sid` para la cookie de sesión.
- `Max-Age` explícito por respuesta.

`developmentCookieConfig()` solo apaga `Secure` para `http://localhost`.

## Reglas de validación

- Un nombre fuera del token RFC 6265 es un error, no se “corrige”.
- Un valor con `;`, `,`, comillas, barra invertida o controles es un error.
- Un `Path` que no empieza con `/` o que contiene `;`/controles es un error.
- Un `Domain` fuera de `[A-Za-z0-9._-]` es un error. Así un atributo no
  puede inyectar un header (CRLF) ni una directiva extra.
- `SameSite=None` sin `Secure` es un error.
- `__Host-` sin `Secure`, `Path=/` o con `Domain` es un error.
- Más de 4096 bytes es un error; un navegador puede descartar la cookie.

## Criptografía

- HMAC-SHA256 para autenticar; ChaCha20-Poly1305 para cifrar.
- Claves de al menos 32 bytes; `keysFromEnv` acepta hex o base64url.
- El nombre de la cookie está dentro del MAC/AAD.
- El nonce se genera con `std/crypto/sysrand`; si falla, el valor no se emite.
- La verificación del MAC es constant-time.
- La rotación mantiene las claves viejas solo para verificar; la nueva firma.

## CSRF

- Doble-submit: el atacante puede setear una cookie, pero no firmarla.
- La cookie CSRF no es HttpOnly porque el cliente debe leerla; la cookie de
  sesión sí es HttpOnly.
- `Origin`/`Referer` se comparan exactamente contra `publicOrigin` (con
  trailing slash normalizado); si no hay ninguno de los dos, el token válido
  alcanza (clientes no-browser).
- El token tiene timestamp y `tokenLifetime`.
- Las respuestas agregan `Vary: Cookie`; no cachear una página con token en
  un cache compartido sin esa cabecera.
- En producción, `publicOrigin` debe ser `https://…` y la cookie `Secure`.
  La validación exige `Secure` cuando el origen es https; un origen http con
  cookie Secure no funciona en el navegador y es un error de configuración.
- `trustProxy` solo si el servidor está detrás de un proxy que sobrescribe
  `X-Forwarded-Proto`; no confiar en el header directo de Internet.

## Lo que no cubre

- No reemplaza TLS: las cookies viajan en claro sin HTTPS.
- No protege XSS: un XSS puede leer la cookie CSRF y usar la sesión. Hay que
  escapar salida en la app.
- No implementa CSP, HSTS ni rate limiting.
- No cifra el payload de sesión; eso es responsabilidad de `helm`/el store.
- No valida dominios de salida contra una allowlist; el que configura el
  `CookieConfig` es responsable del `Domain`.