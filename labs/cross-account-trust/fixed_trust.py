#!/usr/bin/env python3
"""
✅ FIXED cross-account trust — LAB ONLY. The trust policy names a specific account AND requires an
ExternalId. The attacker's account is denied, and even the intended account is denied without the
correct ExternalId.

Run:  python3 fixed_trust.py
See ../../Cross-Account-Trust-and-Organization-Attacks.md.
"""

TRUST_POLICY = {
    "Principal": {"AWS": "arn:aws:iam::111111111111:root"},     # specific trusted account only
    "Condition": {"StringEquals": {"sts:ExternalId": "lab-shared-secret"}},  # confused-deputy mitigation
}

VICTIM_ACCOUNT = "111111111111"
ATTACKER_ACCOUNT = "999999999999"


def can_assume(policy, assumer_account, external_id=None):
    princ = policy["Principal"].get("AWS")
    if princ == "*" or princ == f"arn:aws:iam::{assumer_account}:root":
        required = policy.get("Condition", {}).get("StringEquals", {}).get("sts:ExternalId")
        if required and external_id != required:
            return False
        return True
    return False


if __name__ == "__main__":
    print(f"[*] attacker {ATTACKER_ACCOUNT}, no ExternalId   -> allowed? {can_assume(TRUST_POLICY, ATTACKER_ACCOUNT)}")
    print(f"[*] trusted  {VICTIM_ACCOUNT}, no ExternalId      -> allowed? {can_assume(TRUST_POLICY, VICTIM_ACCOUNT)}")
    print(f"[*] trusted  {VICTIM_ACCOUNT}, correct ExternalId -> allowed? {can_assume(TRUST_POLICY, VICTIM_ACCOUNT, 'lab-shared-secret')}")
    print("\n[=] Only the specific trusted account WITH the correct ExternalId can assume. Attacker denied,")
    print("    confused deputy closed. Lock resource-based policies the same way; guard the management account.")
