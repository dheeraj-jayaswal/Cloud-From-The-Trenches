#!/usr/bin/env python3
"""
❌ VULNERABLE posture — LAB ONLY. Findings exist but NO controls are implemented/mapped, so the
traceability checker reports open controls (mandatory/contractual first).

⚠️ Illustrative mappings only — not audit advice.  Run:  python3 vulnerable_posture.py
See ../../Cloud-Governance-and-Compliance-Mapping.md.
"""
from governance import print_report

FINDINGS = [
    {"id": "public-exposure", "controls": []},
    {"id": "iam-privesc", "controls": []},
    {"id": "no-logging", "controls": []},
    {"id": "kms-decrypt", "controls": []},
]

if __name__ == "__main__":
    print("[*] Cloud posture BEFORE controls:")
    r = print_report(FINDINGS)
    mand = sum(1 for m, *_ in r["uncovered"] if m)
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — coverage {r['coverage']:.0%}; {mand} MANDATORY controls open")
    print("    (NIST/SOC2). Each technical finding now reads as a named governance gap with an owner.")
