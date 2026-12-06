#!/usr/bin/env python3
"""Serve only the local environment-editor PWA and its safe template."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


APP_DIR = Path(__file__).resolve().parent
FILES = {
    "/": (APP_DIR / "index.html", "text/html; charset=utf-8"),
    "/index.html": (APP_DIR / "index.html", "text/html; charset=utf-8"),
    "/app.css": (APP_DIR / "app.css", "text/css; charset=utf-8"),
    "/app.mjs": (APP_DIR / "app.mjs", "text/javascript; charset=utf-8"),
    "/env-data.mjs": (APP_DIR / "env-data.mjs", "text/javascript; charset=utf-8"),
    "/vault-data.mjs": (APP_DIR / "vault-data.mjs", "text/javascript; charset=utf-8"),
    "/vault.mjs": (APP_DIR / "vault.mjs", "text/javascript; charset=utf-8"),
    "/sync.mjs": (APP_DIR / "sync.mjs", "text/javascript; charset=utf-8"),
    "/manifest.webmanifest": (APP_DIR / "manifest.webmanifest", "application/manifest+json"),
    "/icon.svg": (APP_DIR / "icon.svg", "image/svg+xml"),
    "/sw.js": (APP_DIR / "sw.js", "text/javascript; charset=utf-8"),
    "/env.example": (APP_DIR / "env.example", "text/plain; charset=utf-8"),
}
SECURITY_HEADERS = (
    (
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; "
        "img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self' https:; "
        "object-src 'none'; manifest-src 'self'",
    ),
    ("Cache-Control", "no-store"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
)


class LocalAppHandler(BaseHTTPRequestHandler):
    """Expose an explicit allowlist, never the deploy folder itself."""

    server_version = "EnvManager/1.0"

    def do_GET(self):
        self._serve_file(send_body=True)

    def do_HEAD(self):
        self._serve_file(send_body=False)

    def _serve_file(self, send_body):
        expected_host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") != expected_host:
            self.send_error(421)
            return

        route = urlsplit(self.path).path
        file_entry = FILES.get(route)
        if file_entry is None:
            self.send_error(404)
            return

        path, content_type = file_entry
        content = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)
        self.end_headers()
        if send_body:
            self.wfile.write(content)


def main():
    parser = argparse.ArgumentParser(description="Run the local environment-editor PWA.")
    parser.add_argument("--port", type=int, default=8765, help="loopback port (default: 8765)")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")

    with ThreadingHTTPServer(("127.0.0.1", args.port), LocalAppHandler) as server:
        print(f"Open http://127.0.0.1:{args.port}/")
        print("Serving only the PWA files and bundled environment template. Press Ctrl-C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")


if __name__ == "__main__":
    main()
