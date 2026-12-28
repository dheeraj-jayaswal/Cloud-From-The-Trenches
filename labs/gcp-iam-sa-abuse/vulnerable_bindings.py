#!/usr/bin/env python3
"""
❌ VULNERABLE GCP IAM — LAB ONLY. Pure Python 3, no cloud, no network, no deps.

GCP SERVICE-ACCOUNT ABUSE. A deterministic impersonation-graph finder. A low-priv user holds
roles/iam.serviceAccountTokenCreator on a privileged service account, so it can mint tokens AS that SA
and inherit its (admin) rights — the classic GCP privesc.

Analysis-first: we show the graph allows impersonation, we don't actually impersonate. See
../../GCP-IAM-and-Service-Account-Abuse.md.  Run:  python3 vulnerable_bindings.py
"""

# member -> list of (role, resource)
BINDINGS = {
    "user:dev@lab": [("roles/iam.serviceAccountTokenCreator", "sa:admin-sa@proj.iam")],  # BUG
    "sa:admin-sa@proj.iam": [("roles/owner", "project:proj")],                           # the prize
}

# roles that enable impersonation / acting-as another identity
IMPERSONATION_ROLES = {"roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser"}


def find_impersonation_paths(member):
    paths = []
    for role, resource in BINDINGS.get(member, []):
        if role in IMPERSONATION_ROLES and resource.startswith("sa:"):
            target = resource[3:]
            target_roles = [r for r, _ in BINDINGS.get(f"sa:{target}", [])]
            paths.append((target, target_roles))
    return paths


if __name__ == "__main__":
    print("[*] Analysing member 'user:dev@lab'...")
    for target, roles in find_impersonation_paths("user:dev@lab"):
        print(f"    IMPERSONATION: can mint tokens AS {target} -> inherits {roles}")
    print("\n[=] EVIDENCE: STRONG SIGNAL (lab, analysis) — dev can impersonate admin-sa (roles/owner).")
    print("    Proven via the binding graph; VERIFIED would be `gcloud --impersonate-service-account` in a sandbox.")
