#!/usr/bin/env python3
"""Example receiver for Ammit webhooks. Needs only Python.

    AMMIT_HOOK_SECRET=... python3 receiver.py [port]
"""

import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer

MAX_BODY = 5 * 1024 * 1024


def is_genuine(secret, header, body, now=None):
    """Check the X-Ammit-Signature header, and that it is not old."""
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        age = abs((time.time() if now is None else now) - int(parts["t"]))
        wanted = hmac.new(secret.encode(), parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(wanted, parts["v1"]) and age < 300
    except (KeyError, ValueError):
        return False


def handle(event, data):
    """Replace this with your own action. The same id can come more than once."""
    if event == "alert":
        print(f"{data['attribution']} {data.get('src_ip') or data.get('host')} score {data['score']} id {data['id']}", flush=True)
    else:
        print(event, json.dumps(data), flush=True)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self.answer(413)
            return
        body = self.rfile.read(length)
        if not is_genuine(self.server.secret, self.headers.get("X-Ammit-Signature", ""), body):
            self.answer(401)
            return
        handle(self.headers.get("X-Ammit-Event", ""), json.loads(body))
        self.answer(204)

    def answer(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class Server(TCPServer):
    """Like http.server.HTTPServer, without its slow name lookup at the start."""

    allow_reuse_address = True


def make_server(port, secret):
    server = Server(("127.0.0.1", port), Handler)
    server.secret = secret
    return server


if __name__ == "__main__":
    secret = os.environ.get("AMMIT_HOOK_SECRET")
    if not secret:
        sys.exit("set AMMIT_HOOK_SECRET")
    server = make_server(int(sys.argv[1]) if len(sys.argv) > 1 else 8900, secret)
    print("waiting on http://127.0.0.1:%d/" % server.server_address[1], flush=True)
    server.serve_forever()
