import email.message
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from headercheck.core import evaluate, fetch_headers
from headercheck.cli import main

GOOD = {
    "strict-transport-security": "max-age=1",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}


class H(BaseHTTPRequestHandler):
    def version_string(self):
        return "test"

    def date_time_string(self, timestamp=None):
        return "now"

    def do_GET(self):
        self.send_response(200)
        for k, v in GOOD.items():
            self.send_header(k, v)
        self.end_headers()

    def log_message(self, *a):
        pass


class T(unittest.TestCase):
    def test_all_pass(self):
        self.assertTrue(all(ok for _, ok, _ in evaluate(GOOD)))

    def test_missing(self):
        res = dict((n, ok) for n, ok, _ in evaluate({}))
        self.assertFalse(res["Content-Security-Policy"])
        self.assertFalse(res["Clickjacking protection"])

    def test_nosniff_value(self):
        res = dict((n, ok) for n, ok, _ in evaluate({"X-Content-Type-Options": "wrong"}))
        self.assertFalse(res["X-Content-Type-Options"])

    def test_hsts_max_age_zero(self):
        res = dict((n, ok) for n, ok, _ in evaluate({"Strict-Transport-Security": "max-age=0"}))
        self.assertFalse(res["Strict-Transport-Security"])
        res = dict((n, ok) for n, ok, _ in evaluate({"Strict-Transport-Security": "includeSubDomains"}))
        self.assertFalse(res["Strict-Transport-Security"])
        res = dict((n, ok) for n, ok, _ in evaluate({"Strict-Transport-Security": "Max-Age=31536000; preload"}))
        self.assertTrue(res["Strict-Transport-Security"])

    def test_referrer_policy_weak_values(self):
        def ok(v):
            return dict((n, k) for n, k, _ in evaluate({"Referrer-Policy": v}))["Referrer-Policy"]
        self.assertFalse(ok("unsafe-url"))
        self.assertFalse(ok("no-referrer-when-downgrade"))
        self.assertFalse(ok(""))
        # Browsers use the last recognised token in a fallback list.
        self.assertFalse(ok("no-referrer, unsafe-url"))
        self.assertTrue(ok("unsafe-url, strict-origin-when-cross-origin"))
        self.assertTrue(ok("No-Referrer"))
        # Unknown trailing tokens are ignored by browsers, so unsafe-url still applies.
        self.assertFalse(ok("unsafe-url, foo"))
        self.assertFalse(ok("foo"))

    def test_x_frame_options_value(self):
        res = dict((n, ok) for n, ok, _ in evaluate({"X-Frame-Options": "ALLOWALL"}))
        self.assertFalse(res["Clickjacking protection"])
        res = dict((n, ok) for n, ok, _ in evaluate({"X-Frame-Options": "SAMEORIGIN"}))
        self.assertTrue(res["Clickjacking protection"])

    def test_frame_ancestors_value(self):
        def ok(csp, **extra):
            headers = {"Content-Security-Policy": csp, **extra}
            return dict((n, k) for n, k, _ in evaluate(headers))["Clickjacking protection"]
        for weak in ("*", "https:", "http:", "'self' https://*"):
            self.assertFalse(ok(f"frame-ancestors {weak}"), weak)
        for strong in ("'none'", "'self'", "https://*.example.com", ""):
            self.assertTrue(ok(f"Frame-Ancestors {strong}"), strong)
        # The name must be a directive, not text inside another directive's value.
        self.assertFalse(ok("report-uri /frame-ancestors"))
        # Browsers ignore X-Frame-Options when CSP has frame-ancestors.
        self.assertFalse(ok("frame-ancestors *", **{"X-Frame-Options": "DENY"}))
        # A repeated directive is ignored; with several policies, all are enforced.
        self.assertFalse(ok("frame-ancestors *; frame-ancestors 'none'"))
        self.assertTrue(ok("frame-ancestors *, frame-ancestors 'none'"))

    def test_server_version(self):
        names = [n for n, ok, _ in evaluate({"Server": "nginx/1.2.3"}) if not ok]
        self.assertIn("Server version disclosure", names)

    def test_bad_scheme(self):
        with self.assertRaises(ValueError):
            fetch_headers("file:///etc/passwd")

    def test_http_error_status_still_checked(self):
        # A 4xx/5xx response must be evaluated, not reported as a network error (exit 2).
        hdrs = email.message.Message()
        for k, v in GOOD.items():
            hdrs[k] = v
        err = urllib.error.HTTPError("http://example.invalid/", 404, "Not Found", hdrs, None)
        with mock.patch("urllib.request.urlopen", side_effect=err):
            self.assertEqual(fetch_headers("http://example.invalid/")["X-Content-Type-Options"], "nosniff")
            self.assertEqual(main(["http://example.invalid/"]), 0)

    def test_json_output(self):
        import contextlib
        import io
        import json
        bad = dict(GOOD)
        del bad["Permissions-Policy"]
        out = io.StringIO()
        with mock.patch("headercheck.cli.fetch_headers", return_value=bad), contextlib.redirect_stdout(out):
            self.assertEqual(main(["https://example.invalid/", "--json"]), 1)
        data = json.loads(out.getvalue())
        self.assertEqual(data["failed"], 1)
        failed = [c for c in data["checks"] if not c["ok"]]
        self.assertEqual(failed[0]["check"], "Permissions-Policy")
        self.assertTrue(failed[0]["advice"])

    def test_live_server(self):
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            self.assertEqual(main([f"http://127.0.0.1:{srv.server_port}/"]), 0)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
