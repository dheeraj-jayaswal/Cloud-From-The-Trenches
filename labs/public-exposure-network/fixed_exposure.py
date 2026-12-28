#!/usr/bin/env python3
"""
✅ FIXED network exposure — LAB ONLY. Management/DB ports are restricted to a bastion/VPC CIDR (no
0.0.0.0/0), only the public web port stays open, and the snapshot is private. The same evaluator
reports no internet-facing sensitive exposure.

Run:  python3 fixed_exposure.py
See ../../Public-Exposure-and-Network-Misconfig.md.
"""

SECURITY_GROUP = [
    {"port": 22,   "source": "10.0.1.0/24"},   # SSH only from the bastion subnet (prefer SSM/IAP)
    {"port": 5432, "source": "10.0.0.0/16"},   # Postgres only from within the VPC (private endpoint)
    {"port": 443,  "source": "0.0.0.0/0"},     # public web behind an authenticated app/LB
]
SNAPSHOTS = [{"id": "snap-lab-db", "shared_with": "private"}]

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "Postgres",
                   6379: "Redis", 9200: "Elasticsearch", 27017: "Mongo", 6443: "K8s-API"}
PUBLIC = {"0.0.0.0/0", "::/0"}


def exposure_findings():
    out = []
    for rule in SECURITY_GROUP:
        if rule["source"] in PUBLIC and rule["port"] in SENSITIVE_PORTS:
            out.append(f"EXPOSED tcp/{rule['port']} from {rule['source']}")
    for s in SNAPSHOTS:
        if s["shared_with"] in ("all", "public"):
            out.append(f"PUBLIC SNAPSHOT {s['id']}")
    return out


if __name__ == "__main__":
    findings = exposure_findings()
    print(f"    internet-facing sensitive exposures: {findings if findings else 'NONE'}")
    print("\n[=] Management/DB ports restricted to bastion/VPC, snapshot private, only 443 public")
    print("    (behind auth). Default-deny ingress + private data services. Closed.")
