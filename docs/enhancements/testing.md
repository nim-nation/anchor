# anchor — enhancements de testing

Estado: **tentativo**. No está implementado en 0.1.0 y no bloquea el MVP.

## Fuzzing del parser de cookies

Objetivo: encontrar pánicos, consumos no acotados y aceptaciones indebidas en
las rutas que reciben bytes no confiables.

Alcance:

- `parseCookies`: cualquier header `Cookie`; nunca debe lanzar, no debe leer
  fuera del string, debe descartar nombres inválidos y conservar duplicados.
- `validateCookie`/`serialize`: cualquier combinación de nombre, valor,
  `Path`, `Domain` y atributos; la salida nunca debe contener CR/LF ni una
  directiva inyectada, y no puede superar 4096 bytes.
- `openSignedCookie`/`openSealedCookie`: cualquier token `v1...`; nunca debe
  lanzar y no debe aceptar nada sin clave o con un byte alterado.
- `formValue` de CSRF: cuerpos `application/x-www-form-urlencoded`
  arbitrarios.

Enfoque tentativo:

1. `tests/fuzz_cookies.nim` con PRNG determinista (semilla fija) y un corpus
   inicial de casos conocidos: vacío, `a=`, `a=1;`, comillas, CRLF, NUL,
   base64 inválido, tokens truncados y prefijos `__Host-`/`__Secure-`.
2. Dos generadores: bytes aleatorios y mutaciones de casos válidos (flip,
   truncar, duplicar, insertar `;`, `=`, `%`, `\r` o `\n`).
3. Propiedades, no comparación exacta: no raise; no CR/LF en la salida;
   autenticación solo con la clave correcta; tamaño acotado.
4. Entre 10k y 50k casos por corrida, con seed fija para reproducir. No
   guardar corpus gigantes en el repo.
5. Opcional: un harness libFuzzer/AFL fuera de CI, con el mismo punto de
   entrada. Nimony no trae fuzzer integrado; no agregar una dependencia
   pesada al CI sin medir el tiempo.

Criterio de salida: una corrida verde con seed fija y un test de regresión por
cada bug encontrado.
