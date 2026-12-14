from __future__ import annotations

from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .core import (
    ConfigError,
    ScopeError,
    load_allowlist,
    save_csv_report,
    save_report,
    scan_authorized_network,
)


class _DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(config_path: Path, port: int = 8765) -> None:
    allowlist = load_allowlist(config_path)
    latest_report: dict[str, Any] | None = None
    web_root = Path(__file__).with_name("web")

    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, directory=str(web_root), **kwargs)

        def end_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self'; script-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
                "base-uri 'none'; frame-ancestors 'none'",
            )
            super().end_headers()

        def _json(self, status: int, data: dict[str, Any]) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            nonlocal latest_report
            route = urlsplit(self.path).path
            if route == "/api/scopes":
                self._json(200, {"authorized_cidrs": [str(item) for item in allowlist]})
                return
            if route == "/api/report":
                self._json(200, {"report": latest_report})
                return
            super().do_GET()

        def do_POST(self) -> None:
            nonlocal latest_report
            if urlsplit(self.path).path != "/api/scan":
                self._json(404, {"error": "Not found."})
                return
            origin = self.headers.get("Origin")
            if origin:
                try:
                    parsed_origin = urlsplit(origin)
                    same_local_origin = (
                        parsed_origin.scheme == "http"
                        and parsed_origin.hostname in ("127.0.0.1", "localhost")
                        and parsed_origin.port == port
                    )
                except ValueError:
                    same_local_origin = False
                if not same_local_origin:
                    self._json(403, {"error": "Only requests from the local dashboard are accepted."})
                    return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 4096:
                    raise ValueError("Request body must be between 1 and 4096 bytes.")
                request = json.loads(self.rfile.read(length))
                if not isinstance(request, dict) or not isinstance(request.get("network"), str):
                    raise ValueError("Choose one configured private network.")
                if request.get("authorized") is not True:
                    raise ScopeError("Confirm that you own or administer this network.")
                report = scan_authorized_network(
                    request["network"],
                    allowlist,
                    confirmed=True,
                )
                latest_report = report
                save_report(report, Path("reports/latest.json"))
                save_csv_report(report, Path("reports/latest.csv"))
                self._json(200, {"report": report})
            except (ValueError, json.JSONDecodeError, ScopeError, ConfigError) as exc:
                self._json(400, {"error": str(exc)})

        def log_message(self, format_string: str, *args: Any) -> None:
            print(f"[netwatch] {self.address_string()} {format_string % args}")

    server = _DashboardServer(("127.0.0.1", port), Handler)
    print(f"NetWatch dashboard: http://127.0.0.1:{port}/ (loopback only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping NetWatch.")
    finally:
        server.server_close()
