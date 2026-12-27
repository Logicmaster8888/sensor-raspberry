import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ.get("SENTINEL_HMAC_SECRET", "").encode()
SEEN = set()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if not SECRET:
            self.send_response(500)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        sig = self.headers.get("X-Sentinel-Signature-256", "")
        expected = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            self.send_response(401)
            self.end_headers()
            return
        payload = json.loads(body.decode("utf-8"))
        nonce = payload.get("nonce", "")
        if not nonce or nonce in SEEN:
            self.send_response(409)
            self.end_headers()
            return
        SEEN.add(nonce)
        print("[VERIFIED]", json.dumps(payload), flush=True)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    host = os.environ.get("RECEIVER_HOST", "127.0.0.1")
    port = int(os.environ.get("RECEIVER_PORT", "8789"))
    ThreadingHTTPServer((host, port), Handler).serve_forever()
