#!/usr/bin/env python3
"""
❌ VULNERABLE object storage — LAB ONLY. Pure Python 3, no cloud, no network, no deps.

OBJECT STORAGE EXPOSURE. A tiny bucket-policy evaluator + a toy bucket holding a canary object. The
policy allows Principal "*" to s3:GetObject, so an ANONYMOUS (unauthenticated) caller reads the canary.

Simulates an anonymous GET without touching real cloud. See ../../Object-Storage-Exposure.md.
Run:  python3 vulnerable_bucket.py
"""

BUCKET = {
    "name": "lab-canary-bucket",
    "objects": {"canary.txt": "CANARY-7F3A", "public-logo.png": "<bytes>"},
    "block_public_access": False,                      # BUG: BPA off
    "policy": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}],  # BUG: public read
}


def can_read(bucket, principal):
    if bucket["block_public_access"] and principal == "anonymous":
        return False
    for stmt in bucket["policy"]:
        if stmt["Effect"] == "Allow" and stmt["Action"] == "s3:GetObject":
            if stmt["Principal"] == "*" or stmt["Principal"] == principal:
                return True
    return False


def get_object(bucket, principal, key):
    if not can_read(bucket, principal):
        return "AccessDenied"
    return bucket["objects"].get(key, "NoSuchKey")


if __name__ == "__main__":
    print("[*] Anonymous (unauthenticated) GET of the canary object:")
    val = get_object(BUCKET, "anonymous", "canary.txt")
    print(f"    GET {BUCKET['name']}/canary.txt as anonymous -> {val}")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — public-read policy + BPA off exposes {val} to the internet.")
    print("    Also check anonymous LIST and snapshot/backup exposure on a real target.")
