# apivigia

Auditoria rápida e defensiva de segurança de APIs e headers HTTP, em Python
puro (somente biblioteca padrão, zero dependências).

Aponte para uma URL e receba uma nota de 0 a 100 com achados priorizados por
severidade — cada um com explicação e recomendação de correção.

> **Uso autorizado apenas.** Rode o apivigia somente em sistemas seus ou com
> autorização explícita do responsável. Ele faz requisições HTTP comuns
> (GET e, opcionalmente, OPTIONS), mas auditoria sem permissão não é auditoria.

## O que ele checa hoje

- **Transporte e headers** — HTTPS, HSTS, Content-Security-Policy (incl.
  `unsafe-inline`/`unsafe-eval`), `X-Content-Type-Options`, proteção contra
  clickjacking, Referrer-Policy, Permissions-Policy e banners com versão
  (`Server`, `X-Powered-By` etc.).
- **CORS** — curinga `*`, curinga com credenciais e **reflexão de origem**
  (envia um `Origin` de teste e verifica se ele volta refletido).
- **Cookies** — flags `Secure`, `HttpOnly`, `SameSite` (incl. `None` sem
  `Secure`) e regras do prefixo `__Host-`.
- **Métodos HTTP** — com `--methods`, faz um `OPTIONS` e sinaliza métodos
  perigosos (`TRACE`/`TRACK`/`CONNECT`) e métodos de escrita anunciados.
- **JWT** — com `--jwt`, inspeciona header/payload (sem validar assinatura):
  `alg=none`, HMAC, `kid` suspeito, ausência de `exp`, token expirado ou com
  validade longa demais.

## Instalação

Requer Python 3.10+. Sem dependências:

```bash
git clone https://github.com/raphntc/apivigia.git
cd apivigia
python3 -m apivigia https://api.exemplo.com/health
```

Ou instale o comando `apivigia` no seu ambiente:

```bash
pip install .
apivigia https://api.exemplo.com/health
```

## Uso

```bash
# auditoria básica
apivigia https://api.exemplo.com/health

# incluir métodos permitidos (OPTIONS) e inspecionar um JWT
apivigia https://api.exemplo.com/health --methods --jwt "eyJhbGciOi..."

# saída em JSON (para CI/scripts) e falha se houver achado médio ou maior
apivigia https://api.exemplo.com/health --json --fail-on medium
```

Exemplo de saída:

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

## Testes

```bash
python3 -m unittest discover -s tests -v
```

O núcleo de análise (`apivigia/core.py`) é formado por funções puras, sem
rede — por isso os testes rodam offline e em milissegundos.

## Roadmap semanal

Este projeto evolui em incrementos semanais, documentados no
[diário de bordo](docs/diario.md). Próximos passos planejados:

- [x] **Semana 1** — headers, CORS (com sonda de reflexão), cookies, métodos,
  JWT, nota A–F, saída JSON e `--fail-on` para CI.
- [ ] **Semana 2** — checagem de TLS (versão do protocolo e validade do
  certificado) e detecção de headers duplicados/conflitantes.
- [ ] **Semana 3** — leitura de especificação OpenAPI: auditar vários
  endpoints de uma vez e apontar operações sem autenticação declarada.
- [ ] **Semana 4** — checagens de rate limiting e de respostas de erro que
  vazam stack trace; relatório em Markdown.
- [ ] **Semana 5** — GraphQL: introspecção habilitada e sugestões de campos.
- [ ] **Semana 6** — empacotamento no PyPI e GitHub Action oficial.

## Limitações honestas

O apivigia é uma checagem de superfície: ele não substitui um pentest, não
testa autenticação/autorização da lógica da aplicação e não valida assinatura
de JWT. Nota alta significa "headers bem configurados", não "API segura".

## Licença

MIT — veja [LICENSE](LICENSE).
