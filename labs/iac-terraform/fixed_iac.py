#!/usr/bin/env python3
"""
✅ FIXED IaC — LAB ONLY. State holds a secrets-manager REFERENCE (not the value) in an encrypted/locked/
private backend; the module is pinned + from a trusted internal registry with no local-exec. The same
checks find no state secret and no risky module.

Run:  python3 fixed_iac.py
See ../../IaC-and-Terraform-Attacks.md.
"""
import re

TFSTATE = '{"resources":[{"type":"aws_db_instance","attributes":{"db_secret_arn":"arn:aws:secretsmanager:...:db"}}]}'
BACKEND = {"encrypted": True, "locked": True, "public": False, "in_git": False}
MODULE = {"source": "app.terraform.io/myorg/vpc/aws", "pinned": "1.4.0", "local_exec": None, "checksum_verified": True}

SECRET_RE = re.compile(r"CANARY-[0-9A-Fa-f]{4}-?\w*")
TRUSTED_PREFIXES = ("app.terraform.io/myorg/", "registry.internal/")


def scan_state(state):
    return SECRET_RE.findall(state)


def module_findings(mod):
    out = []
    trusted = mod["source"].startswith(TRUSTED_PREFIXES)
    if not trusted or not mod.get("pinned") or not mod.get("checksum_verified"):
        out.append(f"module not trusted/pinned/verified: {mod['source']}")
    if mod.get("local_exec"):
        out.append("local-exec provisioner present")
    return out


if __name__ == "__main__":
    print(f"[*] STATE scan -> secrets recovered: {scan_state(TFSTATE) or '[]'}")
    print(f"[*] BACKEND: {BACKEND}")
    print(f"[*] MODULE review: {module_findings(MODULE) or 'clean (pinned, trusted, verified, no local-exec)'}")
    print("\n[=] No secret in state (reference only), backend encrypted/locked/private, module pinned +")
    print("    trusted + checksum-verified, no provisioner. Least-privilege the apply creds too. Closed.")
