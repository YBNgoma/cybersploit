
from http.server import HTTPServer, BaseHTTPRequestHandler
import sys

class VulnerableHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/" or self.path == "/index.html":
            self.send_response(200)
            self.send_header("Content-type", "text/html")
            self.send_header("Set-Cookie", "session_id=12345") # Insecure cookie
            self.end_headers()
            # Mocks outdated jQuery
            self.wfile.write(b"""
            <html>
            <head>
                <script src="https://code.jquery.com/jquery-1.8.3.min.js"></script>
            </head>
            <body>
                <h1>Vulnerable Site</h1>
            </body>
            </html>
            """)
        elif self.path in ["/.env", "/robots.txt", "/sitemap.xml", "/.DS_Store", "/backup.sql", "/config.php.bak", "/web.config"]:
            self.send_response(200)
            self.send_header("Content-type", "text/plain")
            self.end_headers()
            self.wfile.write(b"SECRET_KEY=12345")
        elif self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/master")
        else:
            self.send_response(404)
            self.end_headers()

if __name__ == "__main__":
    port = 9998
    print(f"Starting vulnerable server on port {port}...")
    httpd = HTTPServer(('127.0.0.1', port), VulnerableHandler)
    httpd.serve_forever()
