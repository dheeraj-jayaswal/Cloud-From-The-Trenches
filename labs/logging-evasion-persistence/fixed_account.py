#!/usr/bin/env python3
"""
✅ FIXED account posture — LAB ONLY. Logging is centralised + protected, the dangerous actions are
removed from the foothold role, and HIGH-SEV alerts fire on logging changes AND identity/trust/key
creation. The same checks now show the foothold can't blind logging and a backdoor attempt is caught.

Run:  python3 fixed_account.py
See ../../Logging-Detection-Evasion-and-Persistence.md.
"""

FOOTHOLD = {"actions": {"s3:GetObject", "dynamodb:GetItem"}}            # least-priv; no logging/IAM control
ALERTS_ON = {"cloudtrail:StopLogging", "cloudtrail:DeleteTrail",
             "iam:CreateUser", "iam:CreateAccessKey",
             "iam:UpdateAssumeRolePolicy", "iam:CreateSAMLProvider"}    # HIGH-SEV alerts

IDENTITIES = {"breached-dev"}


def can(action):
    return action in FOOTHOLD["actions"]


def create_backdoor():
    user = "zz-lab-backdoor-DELETE-ME"
    alerted = "iam:CreateUser" in ALERTS_ON
    if alerted:
        return None, None, True               # SOC catches it immediately
    IDENTITIES.add(user)
    return user, "FAKE-AKIA-BACKDOOR", False


if __name__ == "__main__":
    print("[*] Detection-evasion capability:")
    print(f"    can StopLogging? {can('cloudtrail:StopLogging')}  (removed from foothold role)")
    print(f"    alert on logging-disable? {'cloudtrail:StopLogging' in ALERTS_ON}")
    print("[*] Persistence attempt:")
    user, key, alerted = create_backdoor()
    print(f"    backdoor user creation alerted? {alerted}; user created? {user is not None}")
    print("\n[=] Foothold can't disable logging (least-priv), logging is centralised/immutable, and")
    print("    identity/key/trust creation pages the SOC. Eviction != rotation: hunt+remove backdoors. Closed.")
