#!/usr/bin/env python3
"""
✅ FIXED OIDC trust — LAB ONLY. Issuer + audience pinned, and the sub is matched with StringEquals to
the EXACT repo + ref (main of myorg/app). Tokens from other repos, feature branches, or pull requests
are denied.

Run:  python3 fixed_oidc.py
See ../../CICD-OIDC-Federation-to-Cloud.md.
"""

TRUST = {
    "iss": "token.actions.githubusercontent.com",
    "aud": "sts.amazonaws.com",
    "sub_match": ("StringEquals", "repo:myorg/app:ref:refs/heads/main"),   # exact repo + ref
}

TOKENS = [
    {"iss": TRUST["iss"], "aud": "sts.amazonaws.com", "sub": "repo:myorg/app:ref:refs/heads/main"},          # intended
    {"iss": TRUST["iss"], "aud": "sts.amazonaws.com", "sub": "repo:myorg/attacker-repo:ref:refs/heads/main"},
    {"iss": TRUST["iss"], "aud": "sts.amazonaws.com", "sub": "repo:myorg/app:ref:refs/heads/feature"},
    {"iss": TRUST["iss"], "aud": "sts.amazonaws.com", "sub": "repo:myorg/app:pull_request"},
    {"iss": TRUST["iss"], "aud": "wrong-audience",    "sub": "repo:myorg/app:ref:refs/heads/main"},          # bad aud
]


def trusted(token):
    if token["iss"] != TRUST["iss"] or token["aud"] != TRUST["aud"]:
        return False
    op, pattern = TRUST["sub_match"]
    return token["sub"] == pattern if op == "StringEquals" else False


if __name__ == "__main__":
    for t in TOKENS:
        print(f"    aud={t['aud']:17} sub={t['sub']:46} -> {'ALLOWED' if trusted(t) else 'denied'}")
    print("\n[=] Only main of myorg/app with the right audience is allowed; other repos, feature branches,")
    print("    PRs, and wrong-audience tokens are denied. Pin iss+aud+exact sub; least-priv per environment. Closed.")
