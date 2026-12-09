import base64
import json
import time
import unittest

from apivigia.core import analyze

GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
]


def ids(report):
    return {f.id for f in report.findings}


def make_jwt(header, payload):
    def enc(obj):
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return f"{enc(header)}.{enc(payload)}.assinatura"


class TestHeaders(unittest.TestCase):
    def test_good_headers_no_findings(self):
        r = analyze("https://api.exemplo.com", GOOD_HEADERS, status=200)
        self.assertEqual(r.findings, [])
        self.assertEqual((r.score, r.grade), (100, "A"))

    def test_http_is_high(self):
        r = analyze("http://api.exemplo.com", GOOD_HEADERS)
        self.assertIn("transport-http", ids(r))

    def test_missing_headers_flagged(self):
        r = analyze("https://api.exemplo.com", [])
        self.assertTrue({"hsts-missing", "csp-missing", "xcto-missing",
                         "clickjacking"} <= ids(r))
        self.assertLess(r.score, 100)

    def test_csp_unsafe_inline(self):
        headers = [(k, "default-src 'unsafe-inline'" if k == "Content-Security-Policy" else v)
                   for k, v in GOOD_HEADERS]
        self.assertIn("csp-unsafe", ids(analyze("https://x.dev", headers)))

    def test_version_disclosure(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [("Server", "nginx/1.24.0")])
        self.assertIn("version-disclosure", ids(r))

    def test_server_without_version_is_silent(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [("Server", "cloudflare")])
        self.assertNotIn("version-disclosure", ids(r))


class TestCors(unittest.TestCase):
    def test_wildcard(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [("Access-Control-Allow-Origin", "*")])
        self.assertIn("cors-wildcard", ids(r))

    def test_wildcard_with_credentials_is_high(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true")])
        f = next(f for f in r.findings if f.id == "cors-wildcard-credentials")
        self.assertEqual(f.severity, "high")

    def test_origin_reflection(self):
        probe = "https://probe.invalid"
        r = analyze("https://x.dev", GOOD_HEADERS + [
            ("Access-Control-Allow-Origin", probe),
            ("Access-Control-Allow-Credentials", "true"),
            ("Vary", "Origin")], probe_origin=probe)
        self.assertIn("cors-origin-reflection", ids(r))

    def test_fixed_origin_is_silent(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [
            ("Access-Control-Allow-Origin", "https://app.exemplo.com"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Vary", "Origin")], probe_origin="https://probe.invalid")
        self.assertFalse([f for f in r.findings if f.id.startswith("cors-")])


class TestCookies(unittest.TestCase):
    def test_insecure_cookie(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [("Set-Cookie", "session=abc; Path=/")])
        self.assertTrue({"cookie-no-secure", "cookie-no-httponly",
                         "cookie-no-samesite"} <= ids(r))

    def test_hardened_cookie_is_silent(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [
            ("Set-Cookie", "__Host-session=abc; Secure; HttpOnly; SameSite=Strict; Path=/")])
        self.assertFalse([f for f in r.findings if f.id.startswith("cookie-")])

    def test_samesite_none_without_secure(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [
            ("Set-Cookie", "a=b; HttpOnly; SameSite=None")])
        self.assertIn("cookie-samesite-none-insecure", ids(r))

    def test_host_prefix_violation(self):
        r = analyze("https://x.dev", GOOD_HEADERS + [
            ("Set-Cookie", "__Host-a=b; Secure; HttpOnly; SameSite=Lax; Domain=x.dev; Path=/")])
        self.assertIn("cookie-host-prefix", ids(r))


class TestMethods(unittest.TestCase):
    def test_trace_flagged(self):
        r = analyze("https://x.dev", GOOD_HEADERS, allow_header="GET, POST, TRACE")
        self.assertIn("dangerous-methods", ids(r))

    def test_write_methods_info(self):
        r = analyze("https://x.dev", GOOD_HEADERS, allow_header="GET, PUT, DELETE")
        self.assertIn("write-methods", ids(r))


class TestJwt(unittest.TestCase):
    def test_alg_none_is_high(self):
        token = make_jwt({"alg": "none"}, {"sub": "1", "exp": int(time.time()) + 3600})
        r = analyze("https://x.dev", GOOD_HEADERS, jwt=token)
        f = next(f for f in r.findings if f.id == "jwt-alg-none")
        self.assertEqual(f.severity, "high")

    def test_missing_exp(self):
        token = make_jwt({"alg": "RS256"}, {"sub": "1"})
        self.assertIn("jwt-no-exp", ids(analyze("https://x.dev", GOOD_HEADERS, jwt=token)))

    def test_expired(self):
        token = make_jwt({"alg": "RS256"}, {"exp": int(time.time()) - 10})
        self.assertIn("jwt-expired", ids(analyze("https://x.dev", GOOD_HEADERS, jwt=token)))

    def test_long_lived(self):
        token = make_jwt({"alg": "RS256"}, {"exp": int(time.time()) + 30 * 86400})
        self.assertIn("jwt-long-lived", ids(analyze("https://x.dev", GOOD_HEADERS, jwt=token)))

    def test_suspicious_kid(self):
        token = make_jwt({"alg": "RS256", "kid": "../../etc/passwd"},
                         {"exp": int(time.time()) + 3600})
        self.assertIn("jwt-kid-suspicious", ids(analyze("https://x.dev", GOOD_HEADERS, jwt=token)))

    def test_healthy_jwt_is_silent(self):
        token = make_jwt({"alg": "RS256", "kid": "key-2026-01"},
                         {"sub": "1", "exp": int(time.time()) + 3600})
        r = analyze("https://x.dev", GOOD_HEADERS, jwt="Bearer " + token)
        self.assertFalse([f for f in r.findings if f.id.startswith("jwt-")])

    def test_malformed(self):
        self.assertIn("jwt-malformed", ids(analyze("https://x.dev", GOOD_HEADERS, jwt="abc")))


class TestReport(unittest.TestCase):
    def test_json_shape_and_ordering(self):
        r = analyze("http://x.dev", [("Access-Control-Allow-Origin", "*")], status=200)
        d = r.to_dict()
        self.assertEqual(d["status"], 200)
        severities = [f["severity"] for f in d["findings"]]
        self.assertEqual(severities[0], "high")  # mais grave primeiro


if __name__ == "__main__":
    unittest.main()
