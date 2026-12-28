#!/usr/bin/env python3
"""
❌ VULNERABLE network exposure — LAB ONLY. Pure Python 3, no cloud, no network, no deps.

PUBLIC EXPOSURE & NETWORK MISCONFIG. A security-group + public-sharing evaluator. It flags sensitive
ports reachable from 0.0.0.0/0 and resources shared publicly — the config evidence that proves an
internet-facing exposure without touching anything.

See ../../Public-Exposure-and-Network-Misconfig.md.  Run:  python3 vulnerable_exposure.py
"""

SECURITY_GROUP = [
    {"port": 22,   "source": "0.0.0.0/0"},    # BUG: SSH open to the world
    {"port": 5432, "source": "0.0.0.0/0"},    # BUG: Postgres open to the world
    {"port": 443,  "source": "0.0.0.0/0"},    # fine: public web
]
SNAPSHOTS = [{"id": "snap-lab-db", "shared_with": "all"}]   # BUG: public snapshot

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "Postgres",
                   6379: "Redis", 9200: "Elasticsearch", 27017: "Mongo", 6443: "K8s-API"}
PUBLIC = {"0.0.0.0/0", "::/0"}


def exposure_findings():
    out = []
    for rule in SECURITY_GROUP:
        if rule["source"] in PUBLIC and rule["port"] in SENSITIVE_PORTS:
            out.append(f"EXPOSED tcp/{rule['port']} ({SENSITIVE_PORTS[rule['port']]}) from {rule['source']}")
    for s in SNAPSHOTS:
        if s["shared_with"] in ("all", "public"):
            out.append(f"PUBLIC SNAPSHOT {s['id']} -> anyone can restore it")
    return out


if __name__ == "__main__":
    findings = exposure_findings()
    for f in findings:
        print("   ", f)
    print(f"\n[=] EVIDENCE: VERIFIED-by-analysis (lab) — {len(findings)} internet-facing exposures.")
    print("    A benign external TCP connect would confirm reachability; config alone is already the finding.")
