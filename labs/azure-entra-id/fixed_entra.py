#!/usr/bin/env python3
"""
✅ FIXED Azure Entra ID — LAB ONLY. Graph permissions are least-privilege (no Directory.ReadWrite.All),
credentials are short-lived (workload-identity federation preferred over client secrets), and no
ordinary user owns a privileged SP. The same finder reports a clean posture.

Run:  python3 fixed_entra.py
See ../../Azure-Entra-ID-Attacks.md.
"""

SERVICE_PRINCIPALS = {
    "lab-app": {"graph_app_roles": {"User.Read"},          # minimal scoped permission
                "secret_ttl_months": 0,                     # federated identity, no long-lived secret
                "owners": []},                               # no user owner
    "privileged-sp": {"graph_app_roles": {"RoleManagement.ReadWrite.Directory"},
                      "owners": ["pim-eligible-admin"]},     # governed via PIM, not a standing owner
}

HIGH_PRIV_ROLES = {"Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "Application.ReadWrite.All"}
ORDINARY_USER = lambda o: o.startswith("user:")


def findings():
    out = []
    for sp, cfg in SERVICE_PRINCIPALS.items():
        over = cfg["graph_app_roles"] & HIGH_PRIV_ROLES
        if over and any(ORDINARY_USER(o) for o in cfg.get("owners", [])):
            out.append(f"{sp}: ordinary user can add creds to privileged SP")   # would flag; now none
        if cfg.get("secret_ttl_months", 0) >= 12:
            out.append(f"{sp}: long-lived secret")
    return out


if __name__ == "__main__":
    fs = findings()
    print("[*] Entra analysis after hardening:")
    print(f"    findings: {fs if fs else 'NONE'}")
    print("\n[=] lab-app uses a minimal Graph scope + federated identity (no long-lived secret); the")
    print("    privileged SP has no ordinary-user owner (PIM-governed). Alert on addPassword/addKey. Closed.")
