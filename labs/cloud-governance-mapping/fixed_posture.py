#!/usr/bin/env python3
"""
✅ FIXED posture — LAB ONLY. Controls are implemented and MAPPED to each finding's obligations, so the
checker shows full coverage and no open mandatory controls.

⚠️ Illustrative mappings only — not audit advice.  Run:  python3 fixed_posture.py
See ../../Cloud-Governance-and-Compliance-Mapping.md.
"""
from governance import print_report, CONTROLS


def all_controls_for(fid):
    return [f"{regime}:{ctrl}" for regime, ctrl, _ in CONTROLS[fid]]


FINDINGS = [{"id": fid, "controls": all_controls_for(fid)}
            for fid in ("public-exposure", "iam-privesc", "no-logging", "kms-decrypt")]

if __name__ == "__main__":
    print("[*] Cloud posture AFTER controls mapped + implemented:")
    r = print_report(FINDINGS)
    print(f"\n[=] coverage {r['coverage']:.0%}; no uncovered mandatory controls. The same findings now")
    print("    trace to implemented controls across CIS / NIST 800-53 / CSA CCM / SOC 2. Closed (illustrative).")
