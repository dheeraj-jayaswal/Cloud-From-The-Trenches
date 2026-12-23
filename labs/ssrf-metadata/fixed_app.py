#!/usr/bin/env python3
"""
✅ FIXED toy app — LAB ONLY, fully local.

The same feature, hardened so the SSRF→metadata chain dies:
  1. Resolve the destination and REFUSE link-local / private / loopback ranges (defeats the metadata IP).
  2. Enforce a strict allow-list of hosts the feature is actually meant to reach.

These are the app-side mitigations. The CLOUD-side fix is just as important and belongs on the instance:
  - Enforce IMDSv2 (session-token / PUT required) and set the hop limit to 1.
  - Scope the instance role to least privilege so even a reachable token is nearly useless.
  - Block egress to 169.254.169.254 from the workload where feasible.
(See ../../Cloud-Metadata-and-SSRF.md.)

Requires: pip install flask requests
"""
import ipaddress
import socket
from urllib.parse import urlparse

from flask import Flask, request
import requests

app = Flask(__name__)

ALLOWED_HOSTS = {"api.example.com", "images.example.com"}  # the feature's real, intended destinations


def is_safe(url: str) -> bool:
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    if p.hostname not in ALLOWED_HOSTS:
        return False
    # Resolve and reject link-local (169.254.0.0/16), loopback, and private ranges.
    try:
        for res in socket.getaddrinfo(p.hostname, None):
            ip = ipaddress.ip_address(res[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
    except Exception:
        return False
    return True


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    if not is_safe(url):
        return "refused: destination not allowed\n", 403
    try:
        r = requests.get(url, timeout=3)
        return r.text, 200
    except Exception as e:
        return f"error: {e}", 502


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8001)
