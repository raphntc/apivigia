# Changelog

## 0.6.0 — semanas 2–6 adiantadas (09/12/2026)

- Semana 2: checagem de TLS (versão negociada, cifra fraca, certificado
  expirado/vencendo em ≤30 dias) e headers duplicados/conflitantes.
- Semana 3: `--openapi URL_OU_ARQUIVO` — operações sem autenticação
  declarada, servidor em HTTP, sem esquemas de autenticação.
- Semana 4: rate limiting (`RateLimit-*`, 429 sem `Retry-After`), corpo de
  resposta vazando stack trace/erro de banco/debug e relatório `--markdown`.
- Semana 5: `--graphql` — introspecção habilitada e sugestões de campos.
- Semana 6: pacote pronto para PyPI (wheel local validado, sem publicar),
  GitHub Action oficial (`action.yml`) e CI em Python 3.10–3.13.
- 45 testes automatizados (21 novos), somente biblioteca padrão.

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
