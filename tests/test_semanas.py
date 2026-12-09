"""Testes das semanas 2–5 do roadmap (TLS, OpenAPI, rate limit/erros, GraphQL)."""
import time
import unittest

from apivigia.core import analyze, openapi_operations, report_to_markdown

GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
]


def ids(report):
    return {f.id for f in report.findings}


class TestSemana2TlsEDuplicados(unittest.TestCase):
    def test_tls_antigo_e_alto(self):
        r = analyze("https://x.dev", GOOD_HEADERS, tls={"version": "TLSv1.1"})
        f = next(f for f in r.findings if f.id == "tls-old-version")
        self.assertEqual(f.severity, "high")

    def test_tls13_silencioso(self):
        r = analyze("https://x.dev", GOOD_HEADERS,
                    tls={"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                         "cert_days_left": 200})
        self.assertFalse([f for f in r.findings if f.id.startswith("tls-")])

    def test_cert_expirado_e_vencendo(self):
        r = analyze("https://x.dev", GOOD_HEADERS, tls={"cert_days_left": -3})
        self.assertIn("tls-cert-expired", ids(r))
        r = analyze("https://x.dev", GOOD_HEADERS, tls={"cert_days_left": 10})
        self.assertIn("tls-cert-expiring", ids(r))

    def test_cert_not_after_epoch(self):
        r = analyze("https://x.dev", GOOD_HEADERS,
                    tls={"cert_not_after": time.time() - 86400})
        self.assertIn("tls-cert-expired", ids(r))

    def test_cifra_fraca(self):
        r = analyze("https://x.dev", GOOD_HEADERS, tls={"cipher": "RC4-SHA"})
        self.assertIn("tls-weak-cipher", ids(r))

    def test_header_duplicado_conflitante(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [
            ("X-Frame-Options", "DENY"), ("X-Frame-Options", "SAMEORIGIN")])
        self.assertIn("duplicate-header-conflict", ids(r))

    def test_header_duplicado_identico(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [("X-Content-Type-Options", "nosniff")])
        self.assertIn("duplicate-header", ids(r))

    def test_set_cookie_repetido_nao_e_duplicado(self):
        cookie = ("Set-Cookie", "a=b; Secure; HttpOnly; SameSite=Lax")
        r = analyze("https://x.dev", GOOD_HEADERS + [cookie, cookie])
        self.assertFalse([f for f in r.findings if f.id.startswith("duplicate-")])


SPEC = {
    "openapi": "3.0.3",
    "servers": [{"url": "http://api.exemplo.com"}],
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/health": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}},
        "/usuarios": {
            "get": {"responses": {"200": {"description": "ok"}}},
            "post": {"security": [], "responses": {"201": {"description": "ok"}}},
        },
    },
}


class TestSemana3OpenApi(unittest.TestCase):
    def test_operacoes_listadas(self):
        self.assertEqual(len(openapi_operations(SPEC)), 3)

    def test_sem_auth_e_servidor_http(self):
        r = analyze("https://x.dev", GOOD_HEADERS, openapi=SPEC)
        self.assertIn("openapi-http-server", ids(r))
        no_auth = [f for f in r.findings if f.id == "openapi-no-auth"]
        self.assertEqual(len(no_auth), 2)  # /health e POST /usuarios
        post = next(f for f in no_auth if "POST" in f.title)
        self.assertEqual(post.severity, "medium")

    def test_global_security_cobre_operacao(self):
        spec = {"paths": {"/a": {"get": {}}}, "security": [{"bearer": []}],
                "components": {"securitySchemes": {"bearer": {}}}}
        r = analyze("https://x.dev", GOOD_HEADERS, openapi=spec)
        self.assertNotIn("openapi-no-auth", ids(r))

    def test_spec_invalida(self):
        r = analyze("https://x.dev", GOOD_HEADERS, openapi={})
        self.assertIn("openapi-invalid", ids(r))


class TestSemana4RateLimitEErros(unittest.TestCase):
    def test_sem_headers_rate_limit_info(self):
        r = analyze("https://x.dev", GOOD_HEADERS, check_rate_limit=True)
        self.assertIn("rate-limit-headers-missing", ids(r))

    def test_com_rate_limit_silencioso(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [("RateLimit-Limit", "100")],
                    check_rate_limit=True)
        self.assertNotIn("rate-limit-headers-missing", ids(r))

    def test_429_sem_retry_after(self):
        r = analyze("https://x.dev", GOOD_HEADERS, status=429, check_rate_limit=True)
        self.assertIn("rate-limit-no-retry-after", ids(r))

    def test_stack_trace_python(self):
        body = 'Traceback (most recent call last):\n  File "app.py", line 42'
        r = analyze("https://x.dev", GOOD_HEADERS, status=500, body=body)
        self.assertIn("error-stack-trace", ids(r))

    def test_erro_banco_e_corpo_limpo(self):
        r = analyze("https://x.dev", GOOD_HEADERS,
                    body="You have an error in your SQL syntax near...")
        self.assertIn("error-stack-trace", ids(r))
        r = analyze("https://x.dev", GOOD_HEADERS, body='{"erro": "interno"}')
        self.assertNotIn("error-stack-trace", ids(r))

    def test_markdown(self):
        r = analyze("http://x.dev", [], status=500)
        md = report_to_markdown(r)
        self.assertIn("# apivigia — http://x.dev", md)
        self.assertIn("**Correção:**", md)


class TestSemana5Graphql(unittest.TestCase):
    def test_introspecao(self):
        r = analyze("https://x.dev/graphql", GOOD_HEADERS,
                    graphql={"data": {"__schema": {"queryType": {"name": "Query"}}}})
        self.assertIn("graphql-introspection", ids(r))

    def test_sugestao_de_campo(self):
        r = analyze("https://x.dev/graphql", GOOD_HEADERS, graphql={
            "errors": [{"message": "Cannot query field 'usr'. Did you mean 'user'?"}]})
        self.assertIn("graphql-field-suggestions", ids(r))

    def test_resposta_limpa_e_json_str(self):
        r = analyze("https://x.dev/graphql", GOOD_HEADERS,
                    graphql='{"data": {"__schema": null}}')
        self.assertFalse([f for f in r.findings if f.id.startswith("graphql-")])


if __name__ == "__main__":
    unittest.main()
