"""An HTTP server that claims to be Apache httpd 2.4.49 and is not (the Acme lab)."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"<html><body><h1>It works!</h1></body></html>\n"
NOT_FOUND = (
    b'<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
    b"<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n"
    b"<p>The requested URL was not found on this server.</p>\n</body></html>\n"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    sys_version = "(Unix)"  # "Server: Apache/2.4.49 (Unix)", as the real one says

    def _answer(self, body: bool) -> None:
        # Path traversal attempts (%2e, ..) get what a patched server answers: no file.
        found = self.path in ("/", "/index.html")
        status, page = (200, PAGE) if found else (404, NOT_FOUND)
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        if body:
            self.wfile.write(page)

    def do_GET(self) -> None:
        self._answer(body=True)

    def do_POST(self) -> None:  # the RCE variant posts to /cgi-bin/...: nothing runs here
        self._answer(body=True)

    def do_HEAD(self) -> None:
        self._answer(body=False)

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.address_string()} {format % args}", flush=True)


ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
