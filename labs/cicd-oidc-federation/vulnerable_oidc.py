#!/usr/bin/env python3
"""
❌ VULNERABLE OIDC trust — LAB ONLY. Pure Python 3, no cloud, no CI, no deps.

CI/CD -> CLOUD OIDC FEDERATION. An evaluator for a cloud role's OIDC trust condition. The role trusts a
WILDCARD sub ("repo:myorg/*:*"), so a token from ANY repo in the org, ANY ref, and even a pull_request
context matches and would mint cloud credentials.

Analysis of the trust condition is the proof; a GetCallerIdentity from a 2nd repo you own confirms it.
See ../../CICD-OIDC-Federation-to-Cloud.md.  Run:  python3 vulnerable_oidc.py
"""
import fnmatch

# BUG: StringLike wildcard sub — any repo/ref in the org (and PRs) is trusted.
TRUST = {
    "iss": "token.actions.githubusercontent.com",
    "aud": "sts.amazonaws.com",
    "sub_match": ("StringLike", "repo:myorg/*:*"),
}

# tokens the CI provider might present (sub claim):
TOKENS = [
    {"iss": TRUST["iss"], "aud": "sts.amazonaws.com", "sub": "repo:myorg/app:ref:refs/heads/main"},          # intended
    {"iss": TRUST["iss"], "aud": "sts.amazonaws.com", "sub": "repo:myorg/attacker-repo:ref:refs/heads/main"},# any org repo
    {"iss": TRUST["iss"], "aud": "sts.amazonaws.com", "sub": "repo:myorg/app:pull_request"},                 # a PR
]


def trusted(token):
    if token["iss"] != TRUST["iss"] or token["aud"] != TRUST["aud"]:
        return False
    op, pattern = TRUST["sub_match"]
    return fnmatch.fnmatch(token["sub"], pattern) if op == "StringLike" else token["sub"] == pattern


if __name__ == "__main__":
    for t in TOKENS:
        print(f"    token sub={t['sub']:48} -> {'ALLOWED' if trusted(t) else 'denied'}")
    print("\n[=] EVIDENCE: VERIFIED-by-analysis (lab) — a wildcard sub trusts unintended repos AND pull")
    print("    requests. Any org repo (or a PR) can mint cloud creds. Confirm with GetCallerIdentity from a 2nd repo you own.")
