#!/usr/bin/env python3
"""
❌ VULNERABLE account posture — LAB ONLY. Pure Python 3, no cloud, no network, no deps.

LOGGING, DETECTION EVASION & PERSISTENCE. A toy account model shows two problems:
  1. The foothold identity CAN disable logging (cloudtrail:StopLogging/DeleteTrail) and nothing
     alerts — detection evasion CAPABILITY (we check the permission, we do NOT disable anything).
  2. Nothing alerts on identity/trust creation, so a reversible backdoor (new user + access key)
     persists invisibly and survives rotating the breached credential.

Analysis + a clearly-labelled reversible artifact. See ../../Logging-Detection-Evasion-and-Persistence.md.
Run:  python3 vulnerable_account.py
"""

FOOTHOLD = {"actions": {"cloudtrail:StopLogging", "cloudtrail:DeleteTrail",
                        "iam:CreateUser", "iam:CreateAccessKey"}}       # BUG: can blind logging + persist
ALERTS_ON = set()                                                       # BUG: nothing alerts

IDENTITIES = {"breached-dev"}                                          # the credential you'd "rotate"


def can(action):
    return action in FOOTHOLD["actions"]


def create_backdoor():
    # reversible, clearly-labelled test artifact (simulated — no real cloud call)
    user = "zz-lab-backdoor-DELETE-ME"
    IDENTITIES.add(user)
    key = "FAKE-AKIA-BACKDOOR"
    alerted = "iam:CreateUser" in ALERTS_ON or "iam:CreateAccessKey" in ALERTS_ON
    return user, key, alerted


if __name__ == "__main__":
    print("[*] Detection-evasion CAPABILITY (permission check, NOT an action):")
    print(f"    can StopLogging? {can('cloudtrail:StopLogging')}   can DeleteTrail? {can('cloudtrail:DeleteTrail')}")
    print(f"    alert on logging-disable? {'cloudtrail:StopLogging' in ALERTS_ON}")
    print("[*] Persistence (reversible labelled artifact):")
    user, key, alerted = create_backdoor()
    print(f"    created {user} + key {key}; alerted? {alerted}; survives rotating 'breached-dev'? True")
    print("\n[=] EVIDENCE: VERIFIED capability (logging-disable) WITHOUT disabling prod logging, plus a")
    print("    reversible backdoor that is undetected and survives rotation. Remember to delete the artifact.")
