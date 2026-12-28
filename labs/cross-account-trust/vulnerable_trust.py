#!/usr/bin/env python3
"""
❌ VULNERABLE cross-account trust — LAB ONLY. Pure Python 3, no cloud, no network, no deps.

CROSS-ACCOUNT TRUST. A trust-policy evaluator. The role's AssumeRolePolicy trusts Principal "*" with
no ExternalId condition, so ANY account (including an attacker's) can assume it — the confused deputy.

Analysis of the policy document is the proof (a demo from an account you own confirms it). See
../../Cross-Account-Trust-and-Organization-Attacks.md.  Run:  python3 vulnerable_trust.py
"""

# BUG: Principal "*" and no condition -> any AWS account can assume this role.
TRUST_POLICY = {"Principal": {"AWS": "*"}, "Condition": {}}
ROLE_PERMISSIONS = {"*"}                                   # and the role is powerful

VICTIM_ACCOUNT = "111111111111"
ATTACKER_ACCOUNT = "999999999999"                          # attacker-controlled (standing in for a demo)


def can_assume(policy, assumer_account, external_id=None):
    princ = policy["Principal"].get("AWS")
    if princ == "*" or princ == f"arn:aws:iam::{assumer_account}:root":
        cond = policy.get("Condition", {})
        required = cond.get("StringEquals", {}).get("sts:ExternalId")
        if required and external_id != required:
            return False
        return True
    return False


if __name__ == "__main__":
    allowed = can_assume(TRUST_POLICY, ATTACKER_ACCOUNT)
    print(f"[*] Attacker account {ATTACKER_ACCOUNT} assuming the role (no ExternalId)...")
    print(f"    assume allowed? {allowed}   (role grants: {sorted(ROLE_PERMISSIONS)})")
    print(f"\n[=] EVIDENCE: VERIFIED-by-analysis (lab) — Principal \"*\" + no ExternalId = confused deputy;")
    print("    any account assumes a powerful role. A demo from an account YOU own confirms the edge.")
