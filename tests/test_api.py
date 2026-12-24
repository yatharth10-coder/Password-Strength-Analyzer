import http.client
from http.server import ThreadingHTTPServer
import json
import threading
import unittest

from app import Handler


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def post(self, path, data, headers=None):
        request_headers = {"Content-Type": "application/json"}
        if headers:
            request_headers.update(headers)
        return self.request("POST", path, json.dumps(data), request_headers)

    def test_dashboard_static_assets(self):
        for path in ("/", "/style.css", "/app.js"):
            status, headers, content = self.request("GET", path)
            self.assertEqual(status, 200)
            self.assertGreater(len(content), 100)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertIn("default-src 'self'", headers["Content-Security-Policy"])

    def test_analysis_result(self):
        status, _, body = self.post("/api/analyze", {"password": "admin"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["score"], 0)
        self.assertNotIn(b'"password":', body)

    def test_generation_result(self):
        status, _, body = self.post("/api/generate", {"length": 32})
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["password"]), 32)

    def test_default_generation(self):
        status, _, body = self.post("/api/generate", {})
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["password"]), 24)

    def test_bad_inputs(self):
        for payload in ({"password": 123}, {"password": "x" * 513}, {}, []):
            status, _, _ = self.post("/api/analyze", payload)
            self.assertEqual(status, 400)

    def test_invalid_generator(self):
        for payload in ({"length": 129}, {"invalid": True}, {"lowercase": False, "uppercase": False, "digits": False, "symbols": False}):
            status, _, _ = self.post("/api/generate", payload)
            self.assertEqual(status, 400)

    def test_invalid_json(self):
        status, _, _ = self.request("POST", "/api/analyze", "{broken", {"Content-Type": "application/json"})
        self.assertEqual(status, 400)

    def test_wrong_content_type(self):
        status, _, _ = self.request("POST", "/api/analyze", "password=admin", {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 415)

    def test_cross_origin_denied(self):
        status, _, _ = self.post("/api/analyze", {"password": "admin"}, {"Origin": "https://example.org"})
        self.assertEqual(status, 403)

    def test_same_origin_allowed(self):
        status, _, _ = self.post("/api/analyze", {"password": "admin"}, {"Origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual(status, 200)

    def test_bad_host_denied(self):
        status, _, _ = self.request("GET", "/", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)

    def test_request_size_limit(self):
        status, _, _ = self.request("POST", "/api/analyze", "x" * 9000, {"Content-Type": "application/json"})
        self.assertEqual(status, 413)

    def test_unknown_paths(self):
        status, _, _ = self.request("GET", "/data/common_passwords.txt")
        self.assertEqual(status, 404)
        status, _, _ = self.post("/api/unknown", {})
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
