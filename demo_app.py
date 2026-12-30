"""A tiny pretend web app, to try Decoy Guard against."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class App(BaseHTTPRequestHandler):
    def do_GET(self):
        found = self.path == "/"
        body = b"<h1>My shop</h1>\n" if found else b"Not found\n"
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print("Demo app on http://127.0.0.1:3000", flush=True)
    ThreadingHTTPServer(("127.0.0.1", 3000), App).serve_forever()
