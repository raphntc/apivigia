# Diário de bordo

Registro semanal da evolução do apivigia. Toda segunda, um incremento novo
entra aqui (e vira post contando o que foi feito e o que aprendi).

## Semana 1 — o nascimento

O que entrou:

- CLI em Python puro, sem nenhuma dependência externa.
- Checagens de headers de segurança, CORS (incluindo sonda de reflexão de
  origem), cookies, métodos HTTP e JWT.
- Nota de 0 a 100 com conceito A–F, saída em JSON e `--fail-on` para usar em CI.
- 24 testes automatizados rodando offline.

Decisão de arquitetura: separar o núcleo de análise (funções puras, sem rede)
do cliente HTTP. É isso que permite testar cada regra em milissegundos, sem
precisar subir servidor nem mockar requisição.

## Semanas 2–6 — adiantadas em 09/12/2026

A pedido do Raphael, o roadmap inteiro foi adiantado e entregue de uma vez
(versão 0.6.0), sem esperar as segundas seguintes:

- **Semana 2 — TLS e duplicados:** versão/cifra negociadas e validade do
  certificado via `ssl` da biblioteca padrão; headers únicos repetidos com
  valores conflitantes viram achado médio.
- **Semana 3 — OpenAPI:** `--openapi` lê spec JSON 3.x (URL ou arquivo) e
  aponta operações sem autenticação declarada — inclusive `security: []`,
  que desliga a autenticação global de propósito ou por descuido.
- **Semana 4 — rate limit e erros:** headers `RateLimit-*`, 429 sem
  `Retry-After`, corpo vazando stack trace/erro de banco/debug e relatório
  em Markdown (`--markdown`).
- **Semana 5 — GraphQL:** `--graphql` sonda introspecção (`__schema`) e
  sugestões de campos ("Did you mean...?").
- **Semana 6 — PyPI e Action:** `pyproject.toml` completo e wheel gerado
  localmente (publicação no PyPI ainda pendente, sem conta criada);
  `action.yml` oficial e CI testando Python 3.10–3.13.

Testes: de 24 para 45, todos offline. A evolução diária continua; o post
de segunda documenta o que entrar a partir daqui.
