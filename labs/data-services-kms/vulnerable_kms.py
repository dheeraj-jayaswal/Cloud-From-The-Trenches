#!/usr/bin/env python3
"""
❌ VULNERABLE KMS key policy — LAB ONLY. Pure Python 3, no cloud, no network, no deps.

DATA SERVICES & KMS. A KMS key-policy evaluator. The key encrypting a database's data allows
Principal "*" to kms:Decrypt, so a principal with NO data-service IAM can still decrypt the data —
"encrypted at rest" doesn't bind them, because the KEY POLICY is a separate authorization layer.

Analysis of the key policy is the proof. See ../../Data-Services-and-KMS-Abuse.md.
Run:  python3 vulnerable_kms.py
"""

# BUG: key policy grants Decrypt to everyone; no condition.
KEY_POLICY = [{"Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt", "Condition": {}}]
CIPHERTEXT = {"blob": "enc::CANARY-7F3A", "plaintext": "CANARY-7F3A"}   # the DB data key / export


def kms_can_decrypt(policy, principal, via_service=None):
    for st in policy:
        if st["Effect"] != "Allow" or st["Action"] != "kms:Decrypt":
            continue
        p = st["Principal"]
        if p == "*" or p == principal:
            cond = st.get("Condition", {}).get("StringEquals", {})
            need = cond.get("kms:ViaService")
            if need and via_service != need:
                continue
            return True
    return False


def decrypt(policy, principal, via_service=None):
    return CIPHERTEXT["plaintext"] if kms_can_decrypt(policy, principal, via_service) else "AccessDenied"


if __name__ == "__main__":
    foreign = "arn:aws:iam::999999999999:role/attacker"   # no DB/IAM access at all
    print(f"[*] Foreign principal (no data-service IAM) calling kms:Decrypt on the DB key:")
    print(f"    decrypt -> {decrypt(KEY_POLICY, foreign)}")
    print(f"\n[=] EVIDENCE: VERIFIED-by-analysis (lab) — key policy grants '*' kms:Decrypt, so encryption")
    print("    at rest doesn't bind this principal. Audit the KEY POLICY, not just IAM.")
