"""CLI do apivigia: auditoria rápida e defensiva de segurança de APIs/headers.

Uso apenas em sistemas próprios ou com autorização explícita.
"""
from __future__ import annotations

import argparse
import datetime
import json
import socket
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from .core import SEVERITIES, analyze, report_to_markdown

PROBE_ORIGIN = "https://apivigia-probe.invalid"
_SEV_LABEL = {"high": "ALTA ", "medium": "MÉDIA", "low": "BAIXA", "info": "INFO "}
_BODY_LIMIT = 65536


def fetch(url: str, timeout: float, method: str = "GET",
          extra_headers: dict | None = None,
          data: bytes | None = None) -> tuple[int, list[tuple[str, str]], str]:
    req = urllib.request.Request(url, method=method, data=data, headers={
        "User-Agent": f"apivigia/{__version__}",
        "Accept": "application/json, */*;q=0.1",
        **(extra_headers or {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(_BODY_LIMIT).decode("utf-8", "ignore")
            return resp.status, list(resp.headers.items()), body
    except urllib.error.HTTPError as e:  # 4xx/5xx ainda têm headers úteis
        body = e.read(_BODY_LIMIT).decode("utf-8", "ignore") if e.fp else ""
        return e.code, list(e.headers.items()) if e.headers else [], body


def tls_info(url: str, timeout: float) -> dict | None:
    """Versão/cifra/certificado negociados (semana 2). None se não for HTTPS."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((parsed.hostname, parsed.port or 443),
                                      timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as tls:
                cert = tls.getpeercert() or {}
                info = {"version": tls.version(),
                        "cipher": (tls.cipher() or [None])[0]}
                not_after = cert.get("notAfter")
                if not_after:
                    expiry = datetime.datetime.strptime(
                        not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=datetime.timezone.utc)
                    info["cert_not_after"] = expiry.timestamp()
                return info
    except (OSError, ssl.SSLError, ValueError):
        return None


def load_openapi(source: str, timeout: float) -> dict:
    """Spec OpenAPI em JSON, de URL http(s) ou arquivo local (semana 3)."""
    if source.startswith(("http://", "https://")):
        _, _, body = fetch(source, timeout)
        return json.loads(body)
    return json.loads(Path(source).read_text(encoding="utf-8"))


def graphql_probe(url: str, timeout: float) -> list:
    """Introspecção + campo inválido p/ sugestões (semana 5)."""
    payloads = []
    for query in ("{__schema{queryType{name}}}", "{__apivigia_probe__}"):
        try:
            _, _, body = fetch(url, timeout, method="POST",
                               extra_headers={"Content-Type": "application/json"},
                               data=json.dumps({"query": query}).encode())
            payloads.append(json.loads(body))
        except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError, ValueError):
            continue
    return payloads


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apivigia",
        description="Auditoria defensiva de headers, CORS, cookies, métodos, JWT, "
                    "TLS, OpenAPI e GraphQL de uma API. "
                    "Use apenas em sistemas próprios ou autorizados.")
    p.add_argument("url", nargs="?",
                   help="URL da API a auditar (ex.: https://api.exemplo.com/health)")
    p.add_argument("--jwt", help="JWT para inspecionar (header/payload, sem validar assinatura)")
    p.add_argument("--methods", action="store_true",
                   help="também faz um OPTIONS para listar métodos permitidos")
    p.add_argument("--no-cors-probe", action="store_true",
                   help="não envia o header Origin de teste para detectar reflexão de CORS")
    p.add_argument("--openapi", metavar="URL_OU_ARQUIVO",
                   help="audita também uma especificação OpenAPI 3.x em JSON "
                        "(operações sem autenticação declarada)")
    p.add_argument("--graphql", action="store_true",
                   help="a URL é um endpoint GraphQL: testa introspecção e "
                        "sugestões de campos")
    p.add_argument("--json", action="store_true", help="saída em JSON")
    p.add_argument("--markdown", action="store_true", help="relatório em Markdown")
    p.add_argument("--timeout", type=float, default=10.0, help="timeout em segundos (padrão: 10)")
    p.add_argument("--fail-on", choices=SEVERITIES, default=None,
                   help="retorna código 1 se houver achado desta severidade ou maior")
    p.add_argument("--version", action="version", version=f"apivigia {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.url and not args.openapi:
        parser.error("informe a URL da API ou --openapi")
    url = args.url or args.openapi
    if "://" not in url and not Path(url).exists():
        url = f"https://{url}"
    probe = None if args.no_cors_probe else PROBE_ORIGIN

    status, headers, body = None, [], None
    if args.url:
        try:
            status, headers, body = fetch(
                url, args.timeout,
                extra_headers={"Origin": probe} if probe else None)
        except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError) as e:
            print(f"erro ao acessar {url}: {e}", file=sys.stderr)
            return 2

    allow = None
    if args.methods and args.url:
        try:
            _, opt_headers, _ = fetch(url, args.timeout, method="OPTIONS")
            allow = next((v for k, v in opt_headers if k.lower() == "allow"), None)
        except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError):
            allow = None

    spec = None
    if args.openapi:
        try:
            spec = load_openapi(args.openapi, args.timeout)
        except (OSError, ValueError, urllib.error.URLError) as e:
            print(f"erro ao ler OpenAPI {args.openapi}: {e}", file=sys.stderr)
            return 2

    report = analyze(url, headers, status=status, probe_origin=probe,
                     allow_header=allow, jwt=args.jwt,
                     tls=tls_info(url, args.timeout) if args.url else None,
                     body=body, check_rate_limit=bool(args.url),
                     openapi=spec)
    if args.graphql and args.url:
        from .core import analyze_graphql
        for payload in graphql_probe(url, args.timeout):
            analyze_graphql(report, payload)
        order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
        report.findings.sort(key=lambda f: order[f.severity])

    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    elif args.markdown:
        print(report_to_markdown(report), end="")
    else:
        print(f"apivigia — {url}" + (f"  (HTTP {status})" if status else ""))
        print(f"nota: {report.score}/100 ({report.grade}) · {len(report.findings)} achado(s)\n")
        for f in report.findings:
            print(f"[{_SEV_LABEL[f.severity]}] {f.title}")
            print(f"        {f.detail}")
            print(f"        → {f.recommendation}")
        if not report.findings:
            print("Nenhum achado nas checagens atuais. Continue testando: isso não é um pentest.")

    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) >= threshold for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
