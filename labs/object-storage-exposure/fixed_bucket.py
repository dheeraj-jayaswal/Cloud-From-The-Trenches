#!/usr/bin/env python3
"""
✅ FIXED object storage — LAB ONLY. Block Public Access is ON and the policy grants no public read.
The same anonymous GET is now denied; only authorised principals can read.

Run:  python3 fixed_bucket.py
See ../../Object-Storage-Exposure.md.
"""

BUCKET = {
    "name": "lab-canary-bucket",
    "objects": {"canary.txt": "CANARY-7F3A"},
    "block_public_access": True,                               # BPA on (default for new buckets since Apr 2023)
    "policy": [{"Effect": "Allow", "Principal": "arn:aws:iam::111122223333:role/app",
                "Action": "s3:GetObject"}],                    # least-privilege: a specific role only
}


def can_read(bucket, principal):
    if bucket["block_public_access"] and principal == "anonymous":
        return False                                           # BPA blocks anonymous regardless of policy
    for stmt in bucket["policy"]:
        if stmt["Effect"] == "Allow" and stmt["Action"] == "s3:GetObject":
            if stmt["Principal"] == "*" or stmt["Principal"] == principal:
                return True
    return False


def get_object(bucket, principal, key):
    return bucket["objects"].get(key, "NoSuchKey") if can_read(bucket, principal) else "AccessDenied"


if __name__ == "__main__":
    anon = get_object(BUCKET, "anonymous", "canary.txt")
    app = get_object(BUCKET, "arn:aws:iam::111122223333:role/app", "canary.txt")
    print(f"[*] anonymous GET -> {anon}")
    print(f"[*] authorised app-role GET -> {app}")
    print("\n[=] Anonymous read is AccessDenied (BPA on + no public policy); only the app role reads it.")
    print("    Closed. On real targets, also confirm existing buckets (BPA default only covers NEW ones).")
