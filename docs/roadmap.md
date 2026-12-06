# anchor — roadmap

## Fuera del MVP

- `Partitioned` / CHIPS para cookies cross-site.
- `Priority` y `SameSite=None` con particionado.
- Cookies chunked para valores >4096 bytes (varias cookies con el mismo
  prefijo).
- Base64url estricto y canónico al decodificar (hoy el decoder de std es
  tolerante; el MAC se verifica sobre la forma codificada).
- Parseo de valores entre comillas y de `Expires` de entrada.
- Rotación de claves por CLI; hoy se configura por entorno.
- Límite de tamaño configurable (hoy 4096 fijo).
- Cookie de sesión firmada además del ID aleatorio (hoy `helm` usa ID +
  hash en el store).
- Tests con vectores formales de crypto y fuzzing del parser de cookies. El
  plan tentativo está en
  [enhancements/testing.md](enhancements/testing.md).
- Integración con Inertia: el adapter de sesión vive en `helm`; `anchor` no
  necesita uno. Se revisará cuando se retome Inertia.
