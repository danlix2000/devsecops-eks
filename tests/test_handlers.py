"""Exercise the HTTP handler without requiring a listening socket."""
from io import BytesIO
import json
import re
import unittest
from app.server import Handler, VERSION


class Request:
    def __init__(self, path):
        self.input = BytesIO(f"GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode())
        self.output = bytearray()

    def makefile(self, *_):
        return self.input

    def sendall(self, data):
        self.output.extend(data)


class HandlerTests(unittest.TestCase):
    def get(self, path, status=200):
        request = Request(path)
        Handler(request, ("127.0.0.1", 1), None)
        headers, body = request.output.split(b"\r\n\r\n", 1)
        self.assertEqual(int(headers.split()[1]), status)
        self.assertIn(f"Content-Length: {len(body)}".encode(), headers)
        self.assertIn(b"Cache-Control: no-store", headers)
        return body

    def test_home_response(self):
        self.assertEqual(json.loads(self.get("/")), {"service": "sample", "version": VERSION})

    def test_probes(self):
        for path in ("/healthz", "/readyz"):
            self.assertEqual(json.loads(self.get(path)), {"status": "ok"})

    def test_missing_response(self):
        self.assertEqual(json.loads(self.get("/missing", 404)), {"error": "not found"})

    def counts(self):
        return {code: int(count) for code, count in
                re.findall(rb'(?m)^sample_http_requests_total\{code="(\d+)"\} (\d+)$', self.get("/metrics"))}

    def test_metrics_count_other_requests_by_status_code(self):
        before = self.counts()
        self.assertEqual(set(before), {b"200", b"404"})
        self.get("/")
        self.get("/healthz")
        self.get("/missing", 404)
        self.assertEqual(self.counts(), {b"200": before[b"200"] + 2, b"404": before[b"404"] + 1})
