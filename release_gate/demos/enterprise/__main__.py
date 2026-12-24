"""Run the enterprise demo on this machine: `python -m release_gate.demos.enterprise`.

Needs nothing beyond release-gate itself, no network and no API key. It listens
on this machine only.
"""

from __future__ import annotations

import argparse
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

from release_gate.demos.enterprise import web
from release_gate.demos.enterprise.web import MAX_BODY_BYTES, Response


class _Handler(BaseHTTPRequestHandler):
    # One request at a time, on purpose: the engine reads a submission from the
    # process's working directory.

    #: The demo being served: its page, its path and its answers.
    demo = web

    def _send(self, response: Response) -> None:
        self.send_response(response.status)
        self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(response.body)))
        self.send_header("Cache-Control", "no-store")
        if response.filename:
            self.send_header("Content-Disposition",
                             f'attachment; filename="{response.filename}"')
        self.end_headers()
        self.wfile.write(response.body)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0].rstrip("/")
        if path in ("", self.demo.PAGE_PATH):
            self._send(Response(200, "text/html; charset=utf-8",
                                self.demo.page_html().encode("utf-8")))
        elif path == f"{self.demo.API_PREFIX}start":
            self._send(self.demo.respond("start"))
        else:
            self._send(Response(404, "text/plain; charset=utf-8", b"Not found"))

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, MAX_BODY_BYTES + 1))
        prefix = self.demo.API_PREFIX
        action = self.path[len(prefix):] if self.path.startswith(prefix) else ""
        self._send(self.demo.respond(action, raw))

    def log_message(self, *_args: object) -> None:
        pass


def main(argv: list[str] | None = None, *, handler: type[_Handler] = _Handler,
         name: str = "enterprise") -> int:
    title = name.replace("_", " ")
    parser = argparse.ArgumentParser(prog=f"python -m release_gate.demos.{name}",
                                     description=f"Run the {title} demo on this machine.")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open a browser window")
    args = parser.parse_args(argv)
    try:
        server = HTTPServer(("127.0.0.1", args.port), handler)
    except OSError as exc:
        print(f"Could not listen on port {args.port}: {exc}. Try --port 8790.")
        return 1
    url = f"http://127.0.0.1:{server.server_port}{handler.demo.PAGE_PATH}"
    print(f"{title.capitalize()} demo: {url}\nPress Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
