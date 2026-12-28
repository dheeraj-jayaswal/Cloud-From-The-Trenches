#!/usr/bin/env python3
"""
❌ VULNERABLE IAM posture — LAB ONLY. Pure Python 3, no cloud, no network, no deps.

IAM PRIVILEGE ESCALATION. A deterministic mini "pmapper": given principals + their allowed actions,
it finds escalation PATHS. Here a low-priv 'dev' role holds iam:PassRole + ec2:RunInstances, the
classic combo that lets it launch an instance AND attach a more-privileged role — reaching admin.

Analysis-first (the safe way to prove a privesc path): we show the GRAPH allows it, we don't actually
escalate. See ../../IAM-Privilege-Escalation.md.  Run:  python3 vulnerable_policy.py
"""

# principal -> set of allowed (action) ; role -> privilege level it grants if assumed/passed
PRINCIPALS = {
    "dev":   {"actions": {"ec2:RunInstances", "iam:PassRole", "s3:GetObject"}, "level": "low"},
    "admin-role": {"actions": {"*"}, "level": "admin"},   # the juicy role 'dev' can pass to an instance
}

# escalation rules: (required actions) -> what it yields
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
        if required <= acts or "*" in acts:
            paths.append((sorted(required), how))
    return paths


if __name__ == "__main__":
    paths = find_privesc_paths("dev")
    print("[*] Analysing principal 'dev' (low privilege)...")
    for req, how in paths:
        print(f"    PRIVESC: has {req} -> can {how}")
    print(f"\n[=] EVIDENCE: STRONG SIGNAL (lab, analysis) — 'dev' can reach admin via {paths[0][0]}.")
    print("    Proven by the permission GRAPH, not by escalating. VERIFIED would require a sandbox demo.")
