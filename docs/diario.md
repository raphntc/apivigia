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

Próxima semana: TLS (protocolo e validade do certificado) e headers
duplicados/conflitantes.
