#!/usr/bin/env python3
"""
Cloud governance traceability CHECKER — LAB ONLY. Pure Python 3, no cloud, no network, no deps.

Maps cloud technical findings to governance controls (CIS / NIST 800-53 / CSA CCM / SOC 2) and reports
coverage + uncovered controls, mandatory-first. Imported by vulnerable_posture.py / fixed_posture.py.

⚠️ Illustrative mappings only — NOT audit/legal advice. Real mappings depend on provider/baseline/scope;
confirm with a qualified assessor. Framework facts verified this session (see the page).
"""

# finding-type -> controls it implicates; 'mandatory' flags law/contract (e.g. FedRAMP/SOC2) vs recommended.
CONTROLS = {
    "public-exposure": [("CIS", "network items (SG/NSG)", False),
                        ("NIST-800-53", "SC-7 boundary protection / AC-4", True),
                        ("CSA-CCM", "IVS / network", False),
                        ("SOC2", "Security (Common Criteria)", True)],
    "iam-privesc":     [("CIS", "IAM items", False),
                        ("NIST-800-53", "AC-6 least privilege / AC-2", True),
                        ("CSA-CCM", "IAM", False),
                        ("SOC2", "Security (Common Criteria)", True)],
    "no-logging":      [("CIS", "logging/monitoring items", False),
                        ("NIST-800-53", "AU family (audit)", True),
                        ("CSA-CCM", "logging & monitoring", False),
                        ("SOC2", "Security (Common Criteria)", True)],
    "kms-decrypt":     [("CIS", "KMS items", False),
                        ("NIST-800-53", "SC-12/13 crypto key mgmt", True),
                        ("CSA-CCM", "EKM / cryptography", False),
                        ("SOC2", "Confidentiality", True)],
}


def check(findings):
    total = covered = 0
    uncovered = []
    for f in findings:
        for regime, ctrl, mandatory in CONTROLS.get(f["id"], []):
            total += 1
            if f"{regime}:{ctrl}" in f.get("controls", []):
                covered += 1
            else:
                uncovered.append((mandatory, regime, ctrl, f["id"]))
    uncovered.sort(key=lambda x: (not x[0]))     # mandatory first
    return {"total": total, "covered": covered,
            "coverage": (covered / total if total else 1.0), "uncovered": uncovered}


def print_report(findings):
    r = check(findings)
    print(f"coverage: {r['covered']}/{r['total']}  ({r['coverage']:.0%})")
    if r["uncovered"]:
        print("uncovered controls (mandatory first):")
        for mandatory, regime, ctrl, fid in r["uncovered"]:
            print(f"  [{'MANDATORY' if mandatory else 'recommend'}] {regime:12} {ctrl}   (finding: {fid})")
    else:
        print("no uncovered controls.")
    return r
