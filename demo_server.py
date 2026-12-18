from http.server import BaseHTTPRequestHandler, HTTPServer

PROTECTED = {
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
}


class DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', '/protected')
            self.end_headers()
            return

        if self.path not in ('/basic', '/protected'):
            self.send_error(404)
            return

        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        if self.path == '/protected':
            for key, value in PROTECTED.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(b'HeaderShield local test server')


if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8000), DemoHandler)
    print('Demo: http://127.0.0.1:8000/basic')
    print('Demo: http://127.0.0.1:8000/protected')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()