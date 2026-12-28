#!/usr/bin/env python3
"""
✅ FIXED GCP IAM — LAB ONLY. The TokenCreator grant on the privileged SA is removed; 'dev' keeps only
a minimal role on a minimal resource. The same impersonation-graph finder reports no path to admin-sa.

Run:  python3 fixed_bindings.py
See ../../GCP-IAM-and-Service-Account-Abuse.md.
"""

BINDINGS = {
    # dev no longer has TokenCreator on admin-sa; only a scoped read role on one bucket
    "user:dev@lab": [("roles/storage.objectViewer", "bucket:lab-data")],
    "sa:admin-sa@proj.iam": [("roles/owner", "project:proj")],
}

IMPERSONATION_ROLES = {"roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser"}


def find_impersonation_paths(member):
    paths = []
    for role, resource in BINDINGS.get(member, []):
        if role in IMPERSONATION_ROLES and resource.startswith("sa:"):
            target = resource[3:]
            paths.append((target, [r for r, _ in BINDINGS.get(f"sa:{target}", [])]))
    return paths


if __name__ == "__main__":
    paths = find_impersonation_paths("user:dev@lab")
    print("[*] Analysing member 'user:dev@lab' after removing the TokenCreator grant...")
    print(f"    impersonation paths: {paths if paths else 'NONE'}")
    print("\n[=] No impersonation path to admin-sa. Grant only the minimal role on the minimal resource;")
    print("    prefer workload identity over SA keys; alert on TokenCreator grants + SA key creation. Closed.")
