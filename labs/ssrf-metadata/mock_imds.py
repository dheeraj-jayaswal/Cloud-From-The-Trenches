#!/usr/bin/env python3
"""
Mock IMDS (Instance Metadata Service) — LAB ONLY, fully local.

Emulates the *shape* of the AWS metadata endpoint (169.254.169.254) on localhost so you can see an
SSRF-to-metadata chain without touching a real cloud. It serves OBVIOUSLY-FAKE role credentials.

This is NOT the real metadata service and returns NO real secrets.

Run:  python3 mock_imds.py        # listens on http://127.0.0.1:8169
Then start vulnerable_app.py and follow attack.sh.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer

ROLE = "lab-demo-role"
# Deliberately fake creds — the whole point is that an SSRF can reach this and read them.
FAKE_CREDS = (
    '{\n'
    '  "AccessKeyId": "FAKE-AKIA-LAB-EXAMPLE",\n'
    '  "SecretAccessKey": "FAKE-SECRET-CANARY-7F3A-do-not-use",\n'
    '  "Token": "FAKE-SESSION-TOKEN-lab-only",\n'
    '  "Expiration": "2099-01-01T00:00:00Z"\n'
    '}\n'
)


class IMDS(BaseHTTPRequestHandler):
    def do_GET(self):
        base = "/latest/meta-data/iam/security-credentials/"
        if self.path == base:
            body = ROLE
        elif self.path == base + ROLE:
            body = FAKE_CREDS
        else:
            self.send_error(404, "not found in mock IMDS")
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_):  # quiet
        pass


if __name__ == "__main__":
    print("mock IMDS on http://127.0.0.1:8169  (serves FAKE creds, lab only)")
    HTTPServer(("127.0.0.1", 8169), IMDS).serve_forever()
