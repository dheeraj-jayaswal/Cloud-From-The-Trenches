#!/usr/bin/env python3
"""
❌ VULNERABLE Azure Entra ID — LAB ONLY. Pure Python 3, no tenant, no network, no deps.

AZURE ENTRA ID ATTACKS. A deterministic escalation-graph finder over app registrations / service
principals. An over-privileged app has Microsoft Graph application permission Directory.ReadWrite.All
(admin-consented) with a long-lived client secret — so a leaked secret = directory write as the app.
It also flags who can ADD CREDENTIALS to a privileged SP (the classic Entra privesc edge).

Analysis-first: evaluates the graph, doesn't touch a tenant. See ../../Azure-Entra-ID-Attacks.md.
Run:  python3 vulnerable_entra.py
"""

SERVICE_PRINCIPALS = {
    "lab-app": {"graph_app_roles": {"Directory.ReadWrite.All"},     # BUG: over-broad, admin-consented
                "secret_ttl_months": 24,                             # BUG: long-lived secret
                "owners": ["user:dev@lab"]},                          # BUG: dev can add creds to it
    "privileged-sp": {"graph_app_roles": {"RoleManagement.ReadWrite.Directory"}, "owners": ["user:dev@lab"]},
}

HIGH_PRIV_ROLES = {"Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "Application.ReadWrite.All"}


def findings():
    out = []
    for sp, cfg in SERVICE_PRINCIPALS.items():
        over = cfg["graph_app_roles"] & HIGH_PRIV_ROLES
        if over:
            out.append(f"{sp}: holds high-priv Graph role(s) {sorted(over)}")
        if cfg.get("secret_ttl_months", 0) >= 12:
            out.append(f"{sp}: long-lived client secret ({cfg['secret_ttl_months']}mo) — leak = act as the app")
        for owner in cfg.get("owners", []):
            if over:
                out.append(f"{owner}: can ADD CREDENTIALS to privileged SP {sp} -> escalate")
    return out


if __name__ == "__main__":
    print("[*] Entra app-registration / SP analysis:")
    for f in findings():
        print("    -", f)
    print("\n[=] EVIDENCE: STRONG SIGNAL (lab, analysis) — over-broad Graph perms + long-lived secret +")
    print("    an owner who can add credentials to a privileged SP. Graph-proven; VERIFIED needs your own tenant.")
