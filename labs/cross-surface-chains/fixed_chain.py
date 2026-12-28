#!/usr/bin/env python3
"""
✅ FIXED cross-surface chain — LAB ONLY. Break ANY ONE edge and the whole chain collapses. Here we
show each single control independently defeating the chain:
  • Fix the SSRF (allow-list / block link-local) — hop 1 fails.
  • Enforce IMDSv2 + hop-limit — hop 1→2 fails even if SSRF reaches the IP.
  • Scope the instance role to least privilege — hop 3 fails.

Run:  python3 fixed_chain.py
See ../../Cross-Surface-Chains.md.
"""

METADATA_IP = "169.254.169.254"
FAKE_CREDS = {"AccessKeyId": "FAKE-AKIA-LAB", "SecretAccessKey": "FAKE-CANARY-7F3A"}
S3 = {"lab-bucket/secret.txt": "CANARY-7F3A"}


def ssrf(url, block_link_local):
    if block_link_local and (METADATA_IP in url or url.split("//")[-1].startswith("169.254")):
        return "refused: link-local blocked"
    return f"reached {url}"


def imds(url, imdsv2_required):
    if imdsv2_required:
        return None                      # requires a session token (PUT) the SSRF can't do
    return FAKE_CREDS


def role_reach(creds, scoped):
    if not creds:
        return set()
    return {"dynamodb:GetItem:app-table"} if scoped else {"s3:GetObject", "iam:*"}


def walk(block_link_local=False, imdsv2_required=False, scoped_role=False):
    if "refused" in ssrf(f"http://{METADATA_IP}/", block_link_local):
        return "chain broken at hop 1 (SSRF controlled)"
    creds = imds(f"http://{METADATA_IP}/", imdsv2_required)
    if not creds:
        return "chain broken at hop 1->2 (IMDSv2 enforced)"
    reach = role_reach(creds, scoped_role)
    data = S3.get("lab-bucket/secret.txt") if "s3:GetObject" in reach else "denied"
    return f"chain reached storage: {data}" if data != "denied" else "chain broken at hop 3 (role scoped)"


if __name__ == "__main__":
    print("[*] Break any ONE edge — each independently collapses the chain:")
    print("    fix SSRF only      ->", walk(block_link_local=True))
    print("    enforce IMDSv2 only->", walk(imdsv2_required=True))
    print("    scope role only    ->", walk(scoped_role=True))
    print("\n[=] Any single control defeats app→cloud→account. Prioritise the edge that kills the most")
    print("    chains (usually least-priv roles + IMDSv2). Closed.")
