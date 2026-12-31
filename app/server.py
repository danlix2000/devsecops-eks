"""Sample HTTP service with health, readiness and metrics endpoints."""
import json
import os
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = os.environ.get("APP_VERSION", "local")
# Keep this below the pod termination grace period after its preStop delay.
DRAIN_SECONDS = 10
_lock = threading.Lock()
# Requests by status code. Both series exist from the start so that a rate includes the first request.
_requests = {200: 0, 404: 0}


def metrics():
    with _lock:
        counts = "".join(f'sample_http_requests_total{{code="{code}"}} {count}\n' for code, count in _requests.items())
    return (
        "# HELP sample_http_requests_total Application HTTP requests by status code.\n"
        "# TYPE sample_http_requests_total counter\n"
        f"{counts}"
        "# HELP sample_build_info Source commit of the running release.\n"
        "# TYPE sample_build_info gauge\n"
        f'sample_build_info{{version="{VERSION}"}} 1\n'
    ).encode()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/metrics":
            self.respond(200, metrics(), "text/plain; version=0.0.4")
            return
        if self.path in ("/healthz", "/readyz"):
            status, content = 200, b'{"status":"ok"}'
        elif self.path == "/":
            status, content = 200, json.dumps({"service": "sample", "version": VERSION}).encode()
        else:
            status, content = 404, b'{"error":"not found"}'
        with _lock:
            _requests[status] += 1
        self.respond(status, content)

    def respond(self, status, content, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, fmt, *args):
        # Do not log caller-controlled paths or credentials.
        return


class Server(ThreadingHTTPServer):
    """Stop accepting connections on SIGTERM and allow active requests a limited time to finish."""

    def __init__(self, address):
        super().__init__(address, Handler)
        self._active = 0
        self._idle = threading.Condition()

    def process_request(self, request, client_address):
        with self._idle:
            self._active += 1
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._idle:
                self._active -= 1
                self._idle.notify_all()

    def stop(self, *_):
        # shutdown() waits for serve_forever(), which runs in the thread that receives the signal.
        threading.Thread(target=self.shutdown, daemon=True).start()

    def run(self, drain_seconds=DRAIN_SECONDS):
        signal.signal(signal.SIGTERM, self.stop)
        with self:
            self.serve_forever()  # NOSONAR(S5332) Accepted risk for an internal service, see docs/ARCHITECTURE.md
        with self._idle:
            return self._idle.wait_for(lambda: not self._active, drain_seconds)


def serve(server, drain_seconds=DRAIN_SECONDS):
    if not server.run(drain_seconds):
        # A request thread that writes to stderr during interpreter shutdown can abort the process.
        os._exit(0)


def main():
    serve(Server(("0.0.0.0", 8080)))


if __name__ == "__main__":
    main()
