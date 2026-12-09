<p align="center">
  <img src="assets/banner.svg" alt="apivigia — auditoria defensiva de APIs e headers HTTP" width="100%">
</p>

<p align="center">
  <strong>Uma URL entra. Uma nota A–F e os achados saem.</strong><br>
  Auditoria rápida de headers, CORS, cookies, métodos HTTP, JWT, TLS, OpenAPI e GraphQL — em Python puro, sem dependências.
</p>

<p align="center">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white">
  <img alt="Zero dependências" src="https://img.shields.io/badge/depend%C3%AAncias-zero-3fb950?style=flat-square">
  <img alt="45 testes" src="https://img.shields.io/badge/testes-45%20passando-3fb950?style=flat-square">
  <img alt="Licença MIT" src="https://img.shields.io/badge/licen%C3%A7a-MIT-blue?style=flat-square">
</p>

> ⚠️ **Uso autorizado apenas.** Rode o apivigia somente em sistemas seus ou
> com autorização explícita do responsável. Ele faz requisições HTTP comuns
> (GET e, opcionalmente, OPTIONS), mas auditoria sem permissão não é auditoria.

---

## Em 30 segundos

```bash
git clone https://github.com/raphntc/apivigia.git
cd apivigia
python3 -m apivigia https://api.exemplo.com/health
```

Saída:

```text
apivigia — https://api.exemplo.com/health  (HTTP 200)
nota: 46/100 (D) · 11 achado(s)

[ALTA ] API servida sem HTTPS
        A URL usa o esquema 'http'.
        → Sirva a API apenas via HTTPS e redirecione HTTP para HTTPS.
[MÉDIA] CORS aberto para qualquer origem
        Access-Control-Allow-Origin: *
        → Se a API não é pública, restrinja para uma allowlist de origens.
```

Cada achado vem com **o que foi encontrado** e **como corrigir**, do mais
grave para o menos grave.

---

## Como funciona

<p align="center">
  <img src="assets/arquitetura.svg" alt="Fluxo do apivigia: URL, coleta HTTP, checagens de headers, CORS, cookies, métodos e JWT, e relatório com nota A–F" width="100%">
</p>

1. Você informa a **URL** da API (e, se quiser, um JWT para inspecionar).
2. O apivigia faz um **GET** comum — e um **OPTIONS** se você usar `--methods`.
3. As **checagens** analisam os headers da resposta.
4. Você recebe a **nota de 0 a 100 (A–F)** e a lista de achados priorizados.

O núcleo de análise fica em `apivigia/core.py`, formado por funções puras
sem acesso à rede. É isso que permite testar tudo offline, em milissegundos.

---

## O que ele checa

| Área | O que é verificado |
|---|---|
| 🔒 **Transporte e headers** | HTTPS, HSTS, Content-Security-Policy (incl. `unsafe-inline`/`unsafe-eval`), `X-Content-Type-Options`, proteção contra clickjacking, Referrer-Policy, Permissions-Policy e banners com versão (`Server`, `X-Powered-By` etc.) |
| 🌐 **CORS** | Curinga `*`, curinga com credenciais e **reflexão de origem** — envia um `Origin` de teste e verifica se ele volta refletido |
| 🍪 **Cookies** | Flags `Secure`, `HttpOnly`, `SameSite` (incl. `None` sem `Secure`) e regras do prefixo `__Host-` |
| 🧭 **Métodos HTTP** | Com `--methods`: métodos perigosos (`TRACE`/`TRACK`/`CONNECT`) e métodos de escrita anunciados no `OPTIONS` |
| 🎫 **JWT** | Com `--jwt`: `alg=none`, HMAC, `kid` suspeito, ausência de `exp`, token expirado ou com validade longa demais (inspeção de header/payload, sem validar assinatura) |
| 🔐 **TLS e duplicados** | Versão do protocolo negociada, cifra fraca, certificado expirado/vencendo (≤30 dias) e headers únicos repetidos com valores conflitantes |
| 📄 **OpenAPI** | Com `--openapi URL_OU_ARQUIVO` (JSON 3.x): operações sem autenticação declarada, servidor em HTTP e ausência de esquemas de autenticação |
| 🚦 **Rate limit e erros** | Headers `RateLimit-*`/`Retry-After` (incl. 429 sem `Retry-After`) e corpo de resposta vazando stack trace/erro de banco/página de debug |
| 🕸️ **GraphQL** | Com `--graphql`: introspecção (`__schema`) habilitada e sugestões de nomes de campos |

---

## Instalação

Requer **Python 3.10+**. Nenhuma dependência para instalar.

```bash
git clone https://github.com/raphntc/apivigia.git
cd apivigia
python3 -m apivigia https://api.exemplo.com/health
```

Prefere o comando `apivigia` disponível no terminal?

```bash
pip install .
apivigia https://api.exemplo.com/health
```

---

## Uso

```bash
# auditoria básica
apivigia https://api.exemplo.com/health

# incluir métodos permitidos (OPTIONS) e inspecionar um JWT
apivigia https://api.exemplo.com/health --methods --jwt "eyJhbGciOi..."

# não enviar o Origin de teste da sonda de CORS
apivigia https://api.exemplo.com/health --no-cors-probe

# saída em JSON (para CI/scripts) e falha se houver achado médio ou maior
apivigia https://api.exemplo.com/health --json --fail-on medium

# auditar a especificação OpenAPI (operações sem autenticação) e gerar Markdown
apivigia https://api.exemplo.com --openapi https://api.exemplo.com/openapi.json --markdown

# endpoint GraphQL: introspecção e sugestões de campos
apivigia https://api.exemplo.com/graphql --graphql
```

| Opção | Para que serve |
|---|---|
| `--methods` | Também faz um `OPTIONS` para listar os métodos permitidos |
| `--jwt TOKEN` | Inspeciona header/payload do JWT (sem validar assinatura) |
| `--no-cors-probe` | Não envia o `Origin` de teste que detecta reflexão de CORS |
| `--openapi URL_OU_ARQUIVO` | Audita spec OpenAPI 3.x em JSON (sem autenticação declarada etc.) |
| `--graphql` | A URL é GraphQL: testa introspecção e sugestões de campos |
| `--json` | Saída em JSON, para CI e scripts |
| `--markdown` | Relatório em Markdown |
| `--fail-on SEVERIDADE` | Retorna código 1 se houver achado dessa severidade ou maior (`info`, `low`, `medium`, `high`) |
| `--timeout SEGUNDOS` | Timeout da requisição (padrão: 10) |

---

## Estrutura do projeto

```text
apivigia/
├── apivigia/
│   ├── core.py        ← regras de análise (funções puras, sem rede)
│   ├── cli.py         ← comando de terminal e coleta HTTP
│   ├── __init__.py
│   └── __main__.py    ← permite rodar com python3 -m apivigia
├── tests/
│   ├── test_core.py
│   └── test_semanas.py ← semanas 2–5; 45 testes no total, todos offline
├── docs/
│   └── diario.md      ← diário de bordo da evolução semanal
├── assets/
│   ├── banner.svg
│   └── arquitetura.svg
├── CHANGELOG.md
├── pyproject.toml
└── LICENSE
```

---

## Testes

```bash
python3 -m unittest discover -s tests -v
```

São **45 testes** cobrindo headers, CORS, cookies, métodos, JWT, TLS,
headers duplicados, OpenAPI, rate limiting, stack traces, GraphQL e os
formatos de relatório — todos offline, sem tocar a rede.

---

## Roadmap

Este projeto evolui em incrementos semanais, documentados no
[diário de bordo](docs/diario.md). As semanas 2–6 foram adiantadas e
entregues de uma vez em 09/12/2026 (versão 0.6.0); a evolução diária e o
post de segunda continuam a partir daí:

- [x] **Semana 1** — headers, CORS (com sonda de reflexão), cookies, métodos,
  JWT, nota A–F, saída JSON e `--fail-on` para CI.
- [x] **Semana 2** — checagem de TLS (versão do protocolo e validade do
  certificado) e detecção de headers duplicados/conflitantes.
- [x] **Semana 3** — leitura de especificação OpenAPI: auditar vários
  endpoints de uma vez e apontar operações sem autenticação declarada.
- [x] **Semana 4** — checagens de rate limiting e de respostas de erro que
  vazam stack trace; relatório em Markdown.
- [x] **Semana 5** — GraphQL: introspecção habilitada e sugestões de campos.
- [x] **Semana 6** — pacote pronto para o PyPI (`pyproject.toml` completo,
  wheel gerado e validado localmente; publicação pendente) e GitHub Action
  oficial (`action.yml`) + CI de testes em Python 3.10–3.13.

### Usar como GitHub Action

```yaml
- uses: raphntc/apivigia@main
  with:
    url: https://api.exemplo.com/health
    fail-on: high
```

---

## Limitações honestas

O apivigia é uma checagem de superfície: ele **não substitui um pentest**,
não testa autenticação/autorização da lógica da aplicação e não valida
assinatura de JWT. Nota alta significa "headers bem configurados" — não
"API segura".

## Licença

MIT — veja [LICENSE](LICENSE).
