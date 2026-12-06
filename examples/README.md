# anchor examples

Cada ejemplo es standalone y se enfoca en una capacidad. Los de HTTP son
servidores; los demás terminan solos.

| Ejemplo | Qué muestra |
|---|---|
| [`parse_cookies.nim`](parse_cookies.nim) | `parseCookies`, `get`/`all`/`has`, `serialize` con atributos |
| [`sign_cookie.nim`](sign_cookie.nim) | HMAC, verificación, tamper y rotación de claves |
| [`seal_cookie.nim`](seal_cookie.nim) | ChaCha20-Poly1305 y nombre como AAD |
| [`server/`](server/main.nim) | adapter Stratus: leer, setear y borrar una cookie |
| [`csrf/`](csrf/main.nim) | double-submit firmado + `Origin`/`Referer` |

## Correr

```sh
NIMONY=$HOME/Development/projects/nimony-src/bin/nimony

# core, termina solo
$NIMONY c -r examples/parse_cookies.nim
$NIMONY c -r examples/sign_cookie.nim
$NIMONY c -r examples/seal_cookie.nim

# servidores
./examples/server/run.sh   # :18090
./examples/csrf/run.sh     # :18091
```

`STRATUS_PORT` cambia el puerto. El ejemplo de CSRF usa
`developmentCsrfConfig`, así que funciona sobre `http://localhost`.