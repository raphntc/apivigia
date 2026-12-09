"""Núcleo de análise do apivigia.

Funções puras (sem rede) para analisar headers, cookies, CORS e JWT,
separadas do cliente HTTP para serem testáveis offline.
"""
from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Iterable, Mapping
from urllib.parse import urlparse

SEVERITIES = ("info", "low", "medium", "high")
_SEVERITY_PENALTY = {"info": 0, "low": 3, "medium": 8, "high": 15}


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    url: str
    status: int | None = None
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        penalty = sum(_SEVERITY_PENALTY[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def add(self, *args: str) -> None:
        self.findings.append(Finding(*args))

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "status": self.status,
            "score": self.score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }


def normalize_headers(headers: Mapping[str, str] | Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    """Normaliza headers para {nome_minúsculo: [valores]} preservando repetidos."""
    items = headers.items() if isinstance(headers, Mapping) else headers
    out: dict[str, list[str]] = {}
    for name, value in items:
        out.setdefault(name.strip().lower(), []).append(value.strip())
    return out


def _first(headers: dict[str, list[str]], name: str) -> str | None:
    values = headers.get(name)
    return values[0] if values else None


# ---------------------------------------------------------------- headers

def analyze_headers(report: Report, headers: dict[str, list[str]]) -> None:
    scheme = urlparse(report.url).scheme.lower()

    if scheme != "https":
        report.add("transport-http", "high", "API servida sem HTTPS",
                   f"A URL usa o esquema '{scheme or 'desconhecido'}'.",
                   "Sirva a API apenas via HTTPS e redirecione HTTP para HTTPS.")
    elif not _first(headers, "strict-transport-security"):
        report.add("hsts-missing", "medium", "HSTS ausente",
                   "Strict-Transport-Security não foi enviado.",
                   "Adicione 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.")

    csp = _first(headers, "content-security-policy")
    if not csp:
        report.add("csp-missing", "medium", "Content-Security-Policy ausente",
                   "Nenhuma CSP foi enviada na resposta.",
                   "Para APIs, 'Content-Security-Policy: default-src 'none'; frame-ancestors 'none'' é um bom ponto de partida.")
    else:
        low = csp.lower()
        if "unsafe-inline" in low or "unsafe-eval" in low:
            report.add("csp-unsafe", "low", "CSP permite código inline/eval",
                       "A CSP contém 'unsafe-inline' ou 'unsafe-eval'.",
                       "Remova essas diretivas ou restrinja com nonces/hashes.")

    xcto = _first(headers, "x-content-type-options")
    if not xcto or xcto.lower() != "nosniff":
        report.add("xcto-missing", "low", "X-Content-Type-Options ausente ou inválido",
                   f"Valor encontrado: {xcto!r}.",
                   "Envie 'X-Content-Type-Options: nosniff'.")

    xfo = _first(headers, "x-frame-options")
    frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if not xfo and not frame_ancestors:
        report.add("clickjacking", "low", "Sem proteção contra clickjacking",
                   "Nem X-Frame-Options nem frame-ancestors na CSP.",
                   "Envie 'X-Frame-Options: DENY' ou 'frame-ancestors 'none'' na CSP.")

    if not _first(headers, "referrer-policy"):
        report.add("referrer-policy-missing", "info", "Referrer-Policy ausente",
                   "A política de referrer não foi definida.",
                   "Considere 'Referrer-Policy: no-referrer' para APIs.")

    if not _first(headers, "permissions-policy"):
        report.add("permissions-policy-missing", "info", "Permissions-Policy ausente",
                   "Nenhuma Permissions-Policy foi enviada.",
                   "Considere restringir recursos do navegador não usados pela API.")

    for header in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        value = _first(headers, header)
        if value and re.search(r"\d+\.\d+", value):
            report.add("version-disclosure", "low", f"Versão exposta em {header}",
                       f"{header}: {value}",
                       "Remova ou generalize banners com versão para reduzir fingerprinting.")


# ------------------------------------------------------------------- CORS

def analyze_cors(report: Report, headers: dict[str, list[str]],
                 probe_origin: str | None = None) -> None:
    acao = _first(headers, "access-control-allow-origin")
    if not acao:
        return
    acac = (_first(headers, "access-control-allow-credentials") or "").lower() == "true"

    if acao == "*" and acac:
        report.add("cors-wildcard-credentials", "high",
                   "CORS curinga com credenciais",
                   "Access-Control-Allow-Origin: * junto de Allow-Credentials: true.",
                   "Nunca combine '*' com credenciais; use uma allowlist de origens.")
    elif acao == "*":
        report.add("cors-wildcard", "medium", "CORS aberto para qualquer origem",
                   "Access-Control-Allow-Origin: *",
                   "Se a API não é pública, restrinja para uma allowlist de origens.")
    elif probe_origin and acao == probe_origin:
        sev = "high" if acac else "medium"
        report.add("cors-origin-reflection", sev, "CORS reflete a origem enviada",
                   f"A origem de teste {probe_origin} foi refletida em Access-Control-Allow-Origin"
                   + (" com credenciais permitidas." if acac else "."),
                   "Valide a origem contra uma allowlist fixa; não reflita o header Origin.")

    if acac and acao != "*" and not _first(headers, "vary"):
        report.add("cors-vary-missing", "info", "CORS com credenciais sem Vary: Origin",
                   "Respostas variam por origem, mas o header Vary não foi enviado.",
                   "Adicione 'Vary: Origin' para evitar cache compartilhado incorreto.")


# ---------------------------------------------------------------- cookies

def analyze_cookies(report: Report, headers: dict[str, list[str]]) -> None:
    https = urlparse(report.url).scheme.lower() == "https"
    for raw in headers.get("set-cookie", []):
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0] if parts else "?"
        attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "")
                 for p in parts[1:]}

        if https and "secure" not in attrs:
            report.add("cookie-no-secure", "medium", f"Cookie '{name}' sem flag Secure",
                       "O cookie pode trafegar em HTTP.",
                       "Adicione a flag Secure a todos os cookies de sessão.")
        if "httponly" not in attrs:
            report.add("cookie-no-httponly", "low", f"Cookie '{name}' sem HttpOnly",
                       "O cookie é acessível via JavaScript.",
                       "Adicione HttpOnly se o front-end não precisa ler o cookie.")
        samesite = attrs.get("samesite", "").lower()
        if not samesite:
            report.add("cookie-no-samesite", "low", f"Cookie '{name}' sem SameSite",
                       "Sem SameSite explícito, o comportamento depende do navegador.",
                       "Defina SameSite=Lax ou Strict quando possível.")
        elif samesite == "none" and "secure" not in attrs:
            report.add("cookie-samesite-none-insecure", "medium",
                       f"Cookie '{name}' com SameSite=None sem Secure",
                       "SameSite=None exige Secure; navegadores podem rejeitar o cookie.",
                       "Adicione Secure ou use SameSite=Lax/Strict.")
        if name.startswith("__Host-") and ("secure" not in attrs or "domain" in attrs
                                           or attrs.get("path", "/") != "/"):
            report.add("cookie-host-prefix", "medium",
                       f"Cookie '{name}' viola o prefixo __Host-",
                       "__Host- exige Secure, Path=/ e nenhum atributo Domain.",
                       "Corrija os atributos ou renomeie o cookie.")


# ---------------------------------------------------------------- métodos

DANGEROUS_METHODS = {"TRACE", "TRACK", "CONNECT"}


def analyze_methods(report: Report, allow_header: str | None) -> None:
    if not allow_header:
        return
    methods = {m.strip().upper() for m in allow_header.split(",") if m.strip()}
    dangerous = methods & DANGEROUS_METHODS
    if dangerous:
        report.add("dangerous-methods", "medium",
                   f"Métodos perigosos habilitados: {', '.join(sorted(dangerous))}",
                   f"Allow: {allow_header}",
                   "Desabilite TRACE/TRACK/CONNECT no servidor.")
    write = methods & {"PUT", "DELETE", "PATCH"}
    if write:
        report.add("write-methods", "info",
                   f"Métodos de escrita anunciados: {', '.join(sorted(write))}",
                   f"Allow: {allow_header}",
                   "Confirme que exigem autenticação e autorização adequadas.")


# -------------------------------------------------------------------- JWT

def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def analyze_jwt(report: Report, token: str, now: float | None = None) -> None:
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        report.add("jwt-malformed", "medium", "JWT malformado",
                   "O token não tem os três segmentos header.payload.assinatura.",
                   "Verifique se o token foi copiado por completo.")
        return
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError):
        report.add("jwt-undecodable", "medium", "JWT não decodificável",
                   "Header ou payload não são JSON em base64url válido.",
                   "Verifique a emissão do token.")
        return

    alg = str(header.get("alg", "")).lower()
    if alg in ("none", ""):
        report.add("jwt-alg-none", "high", "JWT com alg=none",
                   "O token declara não usar assinatura.",
                   "Rejeite alg=none e exija um algoritmo forte (ex.: RS256/ES256).")
    elif alg.startswith("hs"):
        report.add("jwt-hmac", "info", f"JWT assinado com HMAC ({header.get('alg')})",
                   "HMAC exige segredo forte e compartilhado só entre emissor e validador.",
                   "Garanta segredo longo/aleatório ou migre para RS256/ES256.")

    kid = str(header.get("kid", ""))
    if kid and re.search(r"(\.\./|/|\\|'|\"|;)", kid):
        report.add("jwt-kid-suspicious", "medium", "JWT com kid suspeito",
                   f"kid={kid!r} contém caracteres de caminho/SQL.",
                   "Valide o kid contra uma allowlist; nunca o use direto em caminho ou query.")

    now = time.time() if now is None else now
    exp = payload.get("exp")
    if exp is None:
        report.add("jwt-no-exp", "medium", "JWT sem expiração (exp)",
                   "O payload não contém a claim exp.",
                   "Emita tokens de curta duração com exp.")
    elif isinstance(exp, (int, float)):
        if exp < now:
            report.add("jwt-expired", "low", "JWT expirado",
                       "A claim exp já passou.",
                       "Renove o token antes de usá-lo.")
        elif exp - now > 7 * 24 * 3600:
            report.add("jwt-long-lived", "low", "JWT com validade longa (> 7 dias)",
                       "Tokens longos ampliam o impacto de um vazamento.",
                       "Reduza a validade e use refresh tokens rotativos.")


# ------------------------------------------------- semana 2: TLS e duplicados

_SINGLETON_HEADERS = (
    "strict-transport-security", "content-security-policy",
    "x-content-type-options", "x-frame-options", "referrer-policy",
    "permissions-policy", "access-control-allow-origin",
    "access-control-allow-credentials", "content-type",
)


def analyze_duplicate_headers(report: Report, headers: dict[str, list[str]]) -> None:
    """Headers que deveriam ser únicos, repetidos com valores conflitantes."""
    for name in _SINGLETON_HEADERS:
        values = headers.get(name, [])
        if len(values) < 2:
            continue
        distinct = {v.strip().lower() for v in values}
        if len(distinct) > 1:
            report.add("duplicate-header-conflict", "medium",
                       f"Header {name} duplicado com valores conflitantes",
                       f"{len(values)} valores diferentes: {values!r}",
                       "Envie o header uma única vez; proxies e navegadores podem "
                       "interpretar duplicados de formas diferentes.")
        else:
            report.add("duplicate-header", "low",
                       f"Header {name} duplicado",
                       f"O mesmo valor foi enviado {len(values)} vezes.",
                       "Remova a duplicação na origem (app ou proxy).")


def analyze_tls(report: Report, tls: Mapping | None, now: float | None = None) -> None:
    """tls: {version, cipher, cert_not_after (epoch), cert_days_left}."""
    if not tls:
        return
    version = str(tls.get("version") or "")
    m = re.search(r"(\d+)\.(\d+)", version)
    if m and (int(m.group(1)), int(m.group(2))) < (1, 2):
        report.add("tls-old-version", "high", f"TLS antigo negociado ({version})",
                   "Versões abaixo de TLS 1.2 têm falhas conhecidas.",
                   "Desabilite TLS 1.0/1.1 e exija TLS 1.2+ (ideal: 1.3).")
    cipher = str(tls.get("cipher") or "")
    if re.search(r"(?i)(RC4|3DES|DES-CBC|NULL|EXPORT|MD5|anon)", cipher):
        report.add("tls-weak-cipher", "medium", f"Cifra TLS fraca ({cipher})",
                   "A cifra negociada usa algoritmo considerado fraco.",
                   "Restrinja as cifras a suítes modernas com forward secrecy.")
    days = tls.get("cert_days_left")
    if days is None and tls.get("cert_not_after") is not None:
        now = time.time() if now is None else now
        days = (float(tls["cert_not_after"]) - now) / 86400
    if days is not None:
        if days < 0:
            report.add("tls-cert-expired", "high", "Certificado TLS expirado",
                       f"Venceu há {abs(int(days))} dia(s).",
                       "Renove o certificado e automatize a renovação.")
        elif days <= 30:
            report.add("tls-cert-expiring", "medium",
                       f"Certificado TLS vence em {int(days)} dia(s)",
                       "Validade curta restante aumenta o risco de indisponibilidade.",
                       "Renove agora e automatize a renovação (ex.: ACME).")


# ------------------------------------------------------- semana 3: OpenAPI

_HTTP_METHODS = ("get", "put", "post", "delete", "patch", "options", "head", "trace")


def openapi_operations(spec: Mapping) -> list[dict]:
    """Lista operações {method, path, operation} de uma spec OpenAPI 3.x."""
    ops = []
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, Mapping):
            continue
        for method in _HTTP_METHODS:
            op = item.get(method)
            if isinstance(op, Mapping):
                ops.append({"method": method.upper(), "path": path, "operation": op})
    return ops


def analyze_openapi(report: Report, spec: Mapping) -> None:
    if not isinstance(spec, Mapping) or not spec.get("paths"):
        report.add("openapi-invalid", "medium", "Especificação OpenAPI inválida ou vazia",
                   "Não foi encontrado o objeto 'paths' (JSON OpenAPI 3.x esperado).",
                   "Confira a URL/arquivo da especificação.")
        return
    global_security = spec.get("security")
    schemes = ((spec.get("components") or {}).get("securitySchemes") or {})
    ops = openapi_operations(spec)
    for server in spec.get("servers") or []:
        url = str((server or {}).get("url") or "")
        if url.startswith("http://"):
            report.add("openapi-http-server", "medium", "Servidor OpenAPI em HTTP",
                       f"servers[].url = {url}",
                       "Declare apenas URLs HTTPS na especificação.")
    if ops and not schemes and not global_security:
        report.add("openapi-no-security-schemes", "low",
                   "OpenAPI sem esquemas de autenticação declarados",
                   "components.securitySchemes está vazio.",
                   "Declare como a API autentica (ex.: bearer JWT, OAuth2).")
    for entry in ops:
        op = entry["operation"]
        # security: [] na operação desliga explicitamente a autenticação global
        secured = op.get("security", global_security)
        if not secured:
            sev = "medium" if entry["method"] in ("POST", "PUT", "PATCH", "DELETE") else "low"
            report.add("openapi-no-auth", sev,
                       f"Operação sem autenticação declarada: {entry['method']} {entry['path']}",
                       "Nem a operação nem a especificação global declaram security.",
                       "Declare security na operação ou confirme que ela é pública de propósito.")


# ------------------------------------------- semana 4: rate limit e erros

_STACK_PATTERNS = (
    (r"Traceback \(most recent call last\)", "stack trace Python"),
    (r'File "[^"]+", line \d+', "stack trace Python"),
    (r"\bat [\w.$]+\([\w.$]+\.java:\d+\)", "stack trace Java"),
    (r"\bat [\w.<>]+ \([^)]*:\d+:\d+\)", "stack trace Node.js"),
    (r"(?i)stack trace", "menção a stack trace"),
    (r"(?i)(SQLSTATE|ORA-\d{5}|You have an error in your SQL syntax|"
     r"pg_query\(\)|Microsoft OLE DB|Unclosed quotation mark)", "erro de banco de dados"),
    (r"(?i)(Django Debug|Werkzeug Debugger|DEBUG = True|"
     r"Whoops, looks like something went wrong)", "página de debug"),
)


def analyze_error_body(report: Report, body: str | None) -> None:
    if not body:
        return
    for pattern, label in _STACK_PATTERNS:
        if re.search(pattern, body):
            report.add("error-stack-trace", "medium",
                       f"Resposta vaza detalhes internos ({label})",
                       "O corpo da resposta contém detalhes de implementação/erro.",
                       "Retorne erros genéricos ao cliente e registre detalhes só no log.")
            return


def analyze_rate_limit(report: Report, headers: dict[str, list[str]],
                       status: int | None = None) -> None:
    has = any(_first(headers, h) for h in (
        "ratelimit-limit", "ratelimit-remaining", "x-ratelimit-limit",
        "x-ratelimit-remaining", "retry-after"))
    if status == 429 and not _first(headers, "retry-after"):
        report.add("rate-limit-no-retry-after", "low",
                   "HTTP 429 sem Retry-After",
                   "O cliente não sabe quando pode tentar de novo.",
                   "Envie Retry-After nas respostas 429.")
    elif not has:
        report.add("rate-limit-headers-missing", "info",
                   "Sem headers de rate limiting",
                   "Nenhum RateLimit/X-RateLimit/Retry-After na resposta.",
                   "Se há limite, anuncie via headers RateLimit-*; se não há, "
                   "considere limitar para conter abuso.")


def report_to_markdown(report: Report) -> str:
    lines = [f"# apivigia — {report.url}", "",
             f"**Nota:** {report.score}/100 ({report.grade})"
             + (f" · HTTP {report.status}" if report.status else "")
             + f" · {len(report.findings)} achado(s)", ""]
    if not report.findings:
        lines.append("Nenhum achado nas checagens atuais. Isso não é um pentest.")
    for f in report.findings:
        lines += [f"## [{f.severity.upper()}] {f.title}", "",
                  f.detail, "", f"**Correção:** {f.recommendation}", ""]
    return "\n".join(lines).rstrip() + "\n"


# ------------------------------------------------------ semana 5: GraphQL

def analyze_graphql(report: Report, payload) -> None:
    """payload: dict (JSON já parseado) ou str da resposta GraphQL."""
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            return
    if not isinstance(payload, Mapping):
        return
    data = payload.get("data") or {}
    if isinstance(data, Mapping) and data.get("__schema"):
        report.add("graphql-introspection", "medium",
                   "Introspecção GraphQL habilitada",
                   "A query __schema retornou o esquema da API.",
                   "Desabilite a introspecção em produção ou exija autenticação.")
    for err in payload.get("errors") or []:
        message = str((err or {}).get("message") or "")
        if "did you mean" in message.lower():
            report.add("graphql-field-suggestions", "low",
                       "GraphQL sugere nomes de campos",
                       f"Erro retornou sugestão: {message[:160]}",
                       "Desabilite sugestões de campos em produção para "
                       "dificultar a enumeração do esquema.")
            break
    analyze_error_body(report, json.dumps(payload, ensure_ascii=False))


# -------------------------------------------------------------- agregador

def analyze(url: str, headers: Mapping[str, str] | Iterable[tuple[str, str]],
            status: int | None = None, probe_origin: str | None = None,
            allow_header: str | None = None, jwt: str | None = None,
            tls: Mapping | None = None, body: str | None = None,
            check_rate_limit: bool = False,
            openapi: Mapping | None = None, graphql=None) -> Report:
    normalized = normalize_headers(headers)
    report = Report(url=url, status=status)
    analyze_headers(report, normalized)
    analyze_duplicate_headers(report, normalized)
    analyze_tls(report, tls)
    analyze_cors(report, normalized, probe_origin=probe_origin)
    analyze_cookies(report, normalized)
    analyze_methods(report, allow_header)
    if check_rate_limit:
        analyze_rate_limit(report, normalized, status=status)
    analyze_error_body(report, body)
    if openapi is not None:
        analyze_openapi(report, openapi)
    if graphql is not None:
        analyze_graphql(report, graphql)
    if jwt:
        analyze_jwt(report, jwt)
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    report.findings.sort(key=lambda f: order[f.severity])
    return report
