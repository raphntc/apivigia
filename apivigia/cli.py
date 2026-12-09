"""CLI do apivigia: auditoria rápida e defensiva de segurança de APIs/headers.

Uso apenas em sistemas próprios ou com autorização explícita.
"""
from __future__ import annotations

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request

from . import __version__
from .core import SEVERITIES, analyze

PROBE_ORIGIN = "https://apivigia-probe.invalid"
_SEV_LABEL = {"high": "ALTA ", "medium": "MÉDIA", "low": "BAIXA", "info": "INFO "}


def fetch(url: str, timeout: float, method: str = "GET",
          extra_headers: dict | None = None) -> tuple[int, list[tuple[str, str]]]:
    req = urllib.request.Request(url, method=method, headers={
        "User-Agent": f"apivigia/{__version__}",
        "Accept": "application/json, */*;q=0.1",
        **(extra_headers or {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, list(resp.headers.items())
    except urllib.error.HTTPError as e:  # 4xx/5xx ainda têm headers úteis
        return e.code, list(e.headers.items()) if e.headers else []


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apivigia",
        description="Auditoria defensiva de headers, CORS, cookies, métodos e JWT de uma API. "
                    "Use apenas em sistemas próprios ou autorizados.")
    p.add_argument("url", help="URL da API a auditar (ex.: https://api.exemplo.com/health)")
    p.add_argument("--jwt", help="JWT para inspecionar (header/payload, sem validar assinatura)")
    p.add_argument("--methods", action="store_true",
                   help="também faz um OPTIONS para listar métodos permitidos")
    p.add_argument("--no-cors-probe", action="store_true",
                   help="não envia o header Origin de teste para detectar reflexão de CORS")
    p.add_argument("--json", action="store_true", help="saída em JSON")
    p.add_argument("--timeout", type=float, default=10.0, help="timeout em segundos (padrão: 10)")
    p.add_argument("--fail-on", choices=SEVERITIES, default=None,
                   help="retorna código 1 se houver achado desta severidade ou maior")
    p.add_argument("--version", action="version", version=f"apivigia {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    url = args.url if "://" in args.url else f"https://{args.url}"
    probe = None if args.no_cors_probe else PROBE_ORIGIN

    try:
        status, headers = fetch(url, args.timeout,
                                extra_headers={"Origin": probe} if probe else None)
    except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError) as e:
        print(f"erro ao acessar {url}: {e}", file=sys.stderr)
        return 2

    allow = None
    if args.methods:
        try:
            _, opt_headers = fetch(url, args.timeout, method="OPTIONS")
            allow = next((v for k, v in opt_headers if k.lower() == "allow"), None)
        except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError):
            allow = None

    report = analyze(url, headers, status=status, probe_origin=probe,
                     allow_header=allow, jwt=args.jwt)

    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"apivigia — {url}  (HTTP {status})")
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
