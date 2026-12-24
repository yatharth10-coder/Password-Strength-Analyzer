"""Run the local Python web dashboard: python app.py.

The HTTP server is intentionally loopback-only, not a public production service.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import webbrowser

from password_analyzer import analyze_password, generate_password

WEB = Path(__file__).resolve().parent / "web"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}
MAX_BODY = 8192


class Handler(BaseHTTPRequestHandler):
    server_version = "PasswordAnalyzer"
    sys_version = ""

    def log_message(self, *_args):
        # Do not persist URLs, requests or password-bearing application payloads.
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, value: dict) -> None:
        self._send(status, json.dumps(value, ensure_ascii=True).encode(), "application/json; charset=utf-8")

    def _trusted_host(self) -> bool:
        port = self.server.server_port
        host = self.headers.get("Host", "")
        return host in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def do_GET(self) -> None:
        if not self._trusted_host():
            self._json(403, {"error": "Local host required."})
            return
        if self.path not in STATIC:
            self._json(404, {"error": "Not found."})
            return
        name, content_type = STATIC[self.path]
        self._send(200, (WEB / name).read_bytes(), content_type)

    def do_POST(self) -> None:
        if not self._trusted_host():
            self._json(403, {"error": "Local host required."})
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin != "http://" + self.headers["Host"]:
            self._json(403, {"error": "Cross-origin requests are not accepted."})
            return
        if self.path not in {"/api/analyze", "/api/generate"}:
            self._json(404, {"error": "Not found."})
            return
        if self.headers.get_content_type() != "application/json":
            self._json(415, {"error": "Send application/json."})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BODY:
                self._json(413, {"error": "Request is empty or too large."})
                return
            payload = json.loads(self.rfile.read(size))
            if not isinstance(payload, dict):
                raise ValueError("Expected a JSON object.")
            if self.path == "/api/analyze":
                if set(payload) != {"password"}:
                    raise ValueError("Expected a password field.")
                result = analyze_password(payload["password"]).to_dict()
            else:
                allowed = {"length", "lowercase", "uppercase", "digits", "symbols"}
                if not set(payload) <= allowed:
                    raise ValueError("Unknown generation option.")
                result = {"password": generate_password(**payload)}
            self._json(200, result)
        except (ValueError, UnicodeError, TypeError) as exc:
            # Never reflect arbitrary input or parser internals.
            message = str(exc) if type(exc) is ValueError else "Invalid request."
            self._json(400, {"error": message})


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the local Password Strength Analyzer dashboard.")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--open", action="store_true", help="Open the dashboard in the default browser.")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError:
        parser.exit(1, "Could not start the server. Try another port, for example --port 8001.\n")
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Password Strength Analyzer is running at {url}", flush=True)
    print("Use sample passwords only. Press Ctrl+C to stop.", flush=True)
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
