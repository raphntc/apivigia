# Changelog

## 0.1.0 — semana 1

Primeira versão pública.

- Auditoria de headers de segurança (HSTS, CSP, nosniff, clickjacking,
  Referrer-Policy, Permissions-Policy) e banners com versão.
- CORS: curinga, curinga com credenciais e sonda de reflexão de origem.
- Cookies: Secure, HttpOnly, SameSite e prefixo `__Host-`.
- Métodos HTTP via OPTIONS (`--methods`): TRACE/TRACK/CONNECT e escrita.
- Inspeção de JWT (`--jwt`): alg=none, HMAC, kid suspeito, exp.
- Nota 0–100 (A–F), saída em JSON e `--fail-on` para CI.
- 24 testes automatizados, somente biblioteca padrão do Python.
