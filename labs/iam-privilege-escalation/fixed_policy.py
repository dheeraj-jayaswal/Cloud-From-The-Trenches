#!/usr/bin/env python3
"""
✅ FIXED IAM posture — LAB ONLY. The escalation primitive is removed: iam:PassRole is scoped to a
single least-privileged role via a condition (iam:PassedToService), and the dangerous standalone
actions aren't granted. The same path-finder now reports NO escalation path for 'dev'.

Run:  python3 fixed_policy.py
See ../../IAM-Privilege-Escalation.md.
"""

PRINCIPALS = {
    # dev can launch instances but can only pass a minimal role (scoped) -> no escalation combo
    "dev": {"actions": {"ec2:RunInstances", "iam:PassRole:app-minimal", "s3:GetObject"}, "level": "low"},
    "admin-role": {"actions": {"*"}, "level": "admin"},
}

ESCALATION_RULES = [
    ({"iam:PassRole", "ec2:RunInstances"},
     "pass a privileged role to a new EC2 instance, then use that instance's credentials"),
    ({"iam:CreatePolicyVersion"}, "set a new default policy version granting more access"),
    ({"iam:AttachUserPolicy"}, "attach AdministratorAccess to self"),
]


def find_privesc_paths(principal):
    acts = PRINCIPALS[principal]["actions"]
    paths = []
    for required, how in ESCALATION_RULES:
        # scoped PassRole (iam:PassRole:app-minimal) does NOT satisfy the generic iam:PassRole requirement
        if required <= acts or "*" in acts:
            paths.append((sorted(required), how))
    return paths


if __name__ == "__main__":
    paths = find_privesc_paths("dev")
    print("[*] Analysing principal 'dev' after scoping PassRole to 'app-minimal'...")
    print(f"    escalation paths found: {paths if paths else 'NONE'}")
    print("\n[=] No privesc path: PassRole is scoped (condition iam:PassedToService=ec2) to a least-")
    print("    privileged role, so the PassRole+RunInstances combo can't borrow admin. Closed.")
