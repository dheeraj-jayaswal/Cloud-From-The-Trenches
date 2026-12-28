#!/usr/bin/env python3
"""
✅ FIXED KMS key policy — LAB ONLY. The key policy grants kms:Decrypt only to the specific DB app role,
and only via the data service (kms:ViaService condition). A foreign principal is denied; even the app
role is denied if the call isn't via RDS.

Run:  python3 fixed_kms.py
See ../../Data-Services-and-KMS-Abuse.md.
"""

KEY_POLICY = [{
    "Effect": "Allow",
    "Principal": "arn:aws:iam::111111111111:role/db-app",
    "Action": "kms:Decrypt",
    "Condition": {"StringEquals": {"kms:ViaService": "rds.eu-west-1.amazonaws.com"}},
}]
CIPHERTEXT = {"blob": "enc::CANARY-7F3A", "plaintext": "CANARY-7F3A"}


def kms_can_decrypt(policy, principal, via_service=None):
    for st in policy:
        if st["Effect"] != "Allow" or st["Action"] != "kms:Decrypt":
            continue
        if st["Principal"] in ("*", principal):
            need = st.get("Condition", {}).get("StringEquals", {}).get("kms:ViaService")
            if need and via_service != need:
                continue
            return True
    return False


def decrypt(policy, principal, via_service=None):
    return CIPHERTEXT["plaintext"] if kms_can_decrypt(policy, principal, via_service) else "AccessDenied"


if __name__ == "__main__":
    foreign = "arn:aws:iam::999999999999:role/attacker"
    app = "arn:aws:iam::111111111111:role/db-app"
    print(f"    foreign principal            -> {decrypt(KEY_POLICY, foreign)}")
    print(f"    app role, direct (not via RDS)-> {decrypt(KEY_POLICY, app)}")
    print(f"    app role, via RDS            -> {decrypt(KEY_POLICY, app, 'rds.eu-west-1.amazonaws.com')}")
    print("\n[=] Only the DB app role, calling via RDS, can decrypt. Foreign principals denied; the key")
    print("    policy no longer bypasses data-service IAM. Audit grants + kill cross-account snapshot exfil. Closed.")
