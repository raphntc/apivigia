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


# -------------------------------------------------------------- agregador

def analyze(url: str, headers: Mapping[str, str] | Iterable[tuple[str, str]],
            status: int | None = None, probe_origin: str | None = None,
            allow_header: str | None = None, jwt: str | None = None) -> Report:
    normalized = normalize_headers(headers)
    report = Report(url=url, status=status)
    analyze_headers(report, normalized)
    analyze_cors(report, normalized, probe_origin=probe_origin)
    analyze_cookies(report, normalized)
    analyze_methods(report, allow_header)
    if jwt:
        analyze_jwt(report, jwt)
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    report.findings.sort(key=lambda f: order[f.severity])
    return report
