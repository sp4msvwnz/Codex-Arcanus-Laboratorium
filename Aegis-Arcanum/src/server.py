
import json
import subprocess
from pathlib import Path
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer
from threading import Lock
from archivum import analyze_connections
from oculus import get_snapshot


HOST = "127.0.0.1"
PORT = 8765

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "dashboard"

SCAN_LOCK = Lock()

FILES = {
    "/": ("index.html", "text/html"),
    "/style.css": ("style.css", "text/css"),
    "/app.js": ("app.js", "text/javascript")
}


class VisoriumHandler(BaseHTTPRequestHandler):

    def respond(self, status, content, content_type):

        self.send_response(status)

        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")

        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'"
        )

        self.end_headers()
        self.wfile.write(content)

    def send_json(self, status, data):

        self.respond(
            status,
            json.dumps(data).encode("utf-8"),
            "application/json"
        )

    def do_GET(self):

        if self.headers.get("Host") != f"{HOST}:{PORT}":
            self.send_json(403, {"error": "Forbidden host"})
            return

        if self.path == "/api/snapshot":

            if self.headers.get("X-Aegis-Client") != "Visorium":
                self.send_json(403, {"error": "Forbidden request"})
                return

            if not SCAN_LOCK.acquire(blocking=False):
                self.send_json(503, {"error": "Scan in progress"})
                return

            try:
                snapshot = get_snapshot()
                
                try: 
                    snapshot["security"] = analyze_connections(snapshot["connections"])

                except (OSError, subprocess.SubprocessError, ValueError,KeyError, TypeError):

                    snapshot["security"] = { "error": "Archivum analysis unavailable" }
                self.send_json(200, snapshot)
            except Exception:
                self.send_json(
                    500,
                    {"error": "Native inspection failed"}
                )

            finally:
                SCAN_LOCK.release()

        elif self.path in FILES:

            filename, content_type = FILES[self.path]

            try:
                content = (DASHBOARD / filename).read_bytes()
                self.respond(200, content, content_type)

            except OSError:
                self.send_json(404, {"error": "File unavailable"})

        else:
            self.send_json(404, {"error": "Not found"})

    def log_message(self, format, *args):
        pass


def main():

    with ThreadingHTTPServer(
        (HOST, PORT),
        VisoriumHandler
    ) as server:

        print("=" * 48)
        print("        AEGIS ARCANUM - VISORIUM")
        print("=" * 48)
        print(f"Dashboard: http://{HOST}:{PORT}")
        print("Mode: Local network monitoring")
        print("Press CTRL+C to terminate.")

        try:
            server.serve_forever()

        except KeyboardInterrupt:
            print("\n[EXIT] Visorium terminated.")


if __name__ == "__main__":
    main()

