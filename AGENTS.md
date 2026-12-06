# anchor — agent notes

- anchor is the cookie package. It knows cookies, signed/encrypted cookie
  values and CSRF double-submit. It never knows sessions or auth.
- The core (`anchor/cookies`, `anchor/crypto`, `anchor/keys`) imports std
  only. `anchor/http` and `anchor/csrf` are the HTTP adapter and may import
  `stratus/http` and `vessel`.
- Cookies are values; `setCookie` writes a `Set-Cookie` header to
  `x.pending`. Stratus merges pending headers into the terminal response.
- Validate before serializing: name/value are RFC 6265 tokens/octets,
  `Path` must be absolute (or empty) and `Domain` must be a DNS name; both
  reject separators and controls so an attribute cannot inject a header.
  `SameSite=None` requires `Secure`, and `__Host-` requires Secure,
  `Path=/` and no Domain.
- Sign with HMAC-SHA256 and seal with ChaCha20-Poly1305 from std. Never add
  custom crypto. The cookie name is part of the MAC/AAD.
- Key rings: sign/seal with `current`; verify/open with `current` then
  `previous`.
- `anchor/csrf` is double-submit: a signed cookie plus the same token in
  `X-XSRF-TOKEN` (`X-CSRF-Token`) or the `_csrf` form field, with an
  Origin/Referer check. CSRF responses carry `Vary: Cookie`.
- Run `./ci/check.sh` (uses `NIMONY`, default `nimony`). It checks the
  boundary, the std-only core, and the tests.
