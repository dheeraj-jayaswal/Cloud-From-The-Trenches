#!/usr/bin/env python3
"""
❌ VULNERABLE cross-surface chain — LAB ONLY. Pure Python 3, no cloud, no network, no deps.

CROSS-SURFACE CHAINS. Walks the canonical app→cloud→account chain in one process (the Capital One
shape): web SSRF → instance metadata (IMDSv1) → over-broad instance role → read a storage canary.
Grades the chain by its weakest EXECUTED link.

Self-contained (no flask/network) so it runs in CI. See ../../Cross-Surface-Chains.md.
Run:  python3 vulnerable_chain.py
"""

METADATA_IP = "169.254.169.254"
FAKE_CREDS = {"AccessKeyId": "FAKE-AKIA-LAB", "SecretAccessKey": "FAKE-CANARY-7F3A"}
INSTANCE_ROLE = {"policy": {"s3:GetObject", "s3:ListBucket", "iam:*"}}   # BUG: over-broad
S3 = {"lab-bucket/secret.txt": "CANARY-7F3A"}
IMDSV2_REQUIRED = False                                                  # BUG: IMDSv1 allowed


def hop1_ssrf(url):
    # BUG: no destination validation — attacker points the app's fetcher at the metadata IP
    if METADATA_IP in url:
        if IMDSV2_REQUIRED:
            return None               # IMDSv2 would require a PUT token first
        return FAKE_CREDS
    return "<page>"


def hop2_role_reach(creds):
    return INSTANCE_ROLE["policy"] if creds else set()


def hop3_impact(reach):
    return S3.get("lab-bucket/secret.txt") if "s3:GetObject" in reach else "denied"


if __name__ == "__main__":
    print("[*] Walking app -> cloud -> account:")
    creds = hop1_ssrf(f"http://{METADATA_IP}/latest/meta-data/iam/security-credentials/")
    print(f"    hop1 SSRF -> metadata creds: {creds}")
    reach = hop2_role_reach(creds)
    print(f"    hop2 instance-role reach: {sorted(reach)}")
    data = hop3_impact(reach)
    print(f"    hop3 impact -> read storage canary: {data}")
    print("\n[=] EVIDENCE: VERIFIED end-to-end (lab) — every edge executed: SSRF→IMDSv1→over-broad role")
    print("    →storage. Grade a real chain by its weakest EXECUTED link; here all hops ran (fake creds).")
