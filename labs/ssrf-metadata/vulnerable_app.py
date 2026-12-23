#!/usr/bin/env python3
"""
❌ VULNERABLE toy app — LAB ONLY, fully local.

A classic SSRF: a "fetch this URL for me" feature with no destination validation. An attacker points
it at the (mock) metadata endpoint and reads the instance role's credentials — the Capital One (2019)
shape, reproduced locally and safely.

Run:  python3 mock_imds.py          # terminal 1
      python3 vulnerable_app.py     # terminal 2  (http://127.0.0.1:8000)
      ./attack.sh                   # terminal 3

Requires: pip install flask requests
"""
from flask import Flask, request
import requests

app = Flask(__name__)


@app.route("/fetch")
def fetch():
    # BUG: the user fully controls the URL; no allow-list, no block on link-local/metadata ranges.
    url = request.args.get("url", "")
    try:
        r = requests.get(url, timeout=3)
        return r.text, 200
    except Exception as e:
        return f"error: {e}", 502


@app.route("/")
def index():
    return "lab SSRF app — try /fetch?url=http://127.0.0.1:8169/latest/meta-data/...\n"


if __name__ == "__main__":
    # In the real world the metadata IP is 169.254.169.254; here the mock is on 127.0.0.1:8169.
    app.run(host="127.0.0.1", port=8000)
