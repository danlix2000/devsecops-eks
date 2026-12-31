import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen
from app.server import Handler, Server, VERSION


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def get(self, path):
        with urlopen(self.url + path, timeout=3) as res:
            return res.status, res.read()

    def test_home(self):
        status, data = self.get("/")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"service": "sample", "version": VERSION})

    def test_health(self):
        for path in ("/healthz", "/readyz"):
            self.assertEqual(self.get(path), (200, b'{"status":"ok"}'))

    def test_metrics(self):
        self.get("/")
        status, body = self.get("/metrics")
        self.assertEqual(status, 200)
        self.assertRegex(body, rb'(?m)^sample_http_requests_total\{code="200"\} [1-9][0-9]*$')
        self.assertIn(f'sample_build_info{{version="{VERSION}"}} 1\n'.encode(), body)

    def test_missing(self):
        with self.assertRaises(HTTPError) as error:
            self.get("/missing")
        self.assertEqual(error.exception.code, 404)


class ShutdownTests(unittest.TestCase):
    def wait_until_refused(self, address):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                socket.create_connection(address, timeout=1).close()
            except ConnectionRefusedError:
                return True
            except ConnectionResetError:
                pass  # The listener closed while this connection was waiting.
            time.sleep(0.01)
        return False

    def test_sigterm_closes_the_listener_and_completes_active_requests(self):
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        server = Server(("127.0.0.1", 0))
        address = server.server_address
        result = {}

        def interact():
            with socket.create_connection(address, timeout=5) as client:
                client.sendall(b"GET /healthz HTTP/1.0\r\n")
                with urlopen(f"http://127.0.0.1:{address[1]}/readyz", timeout=5):
                    os.kill(os.getpid(), signal.SIGTERM)
                result["refused"] = self.wait_until_refused(address)
                client.sendall(b"\r\n")
                result["response"] = client.makefile("rb").read()

        client = threading.Thread(target=interact, daemon=True)
        client.start()
        self.assertTrue(server.run(drain_seconds=10))
        client.join(5)
        self.assertTrue(result["refused"])
        self.assertIn(b"200 OK", result["response"])
        self.assertTrue(result["response"].endswith(b'{"status":"ok"}'))

    def test_process_exits_successfully_with_and_without_a_stalled_client(self):
        code = ("from app.server import Server, serve; server = Server(('127.0.0.1', 0)); "
                "print(server.server_port, flush=True); serve(server, 0.5)")
        for stalled in (False, True):
            with self.subTest(stalled=stalled):
                process = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True,
                                           cwd=Path(__file__).resolve().parents[1])
                self.addCleanup(process.stdout.close)
                self.addCleanup(process.wait)
                self.addCleanup(process.kill)
                port = int(process.stdout.readline())
                with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                    client.sendall(b"GET /healthz HTTP/1.0\r\n" + (b"" if stalled else b"\r\n"))
                    if not stalled:
                        self.assertIn(b"200 OK", client.makefile("rb").read())
                    with urlopen(f"http://127.0.0.1:{port}/readyz", timeout=5):
                        process.send_signal(signal.SIGTERM)
                    self.assertEqual(process.wait(timeout=5), 0)
