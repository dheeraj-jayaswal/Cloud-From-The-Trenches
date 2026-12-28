# Lab: Cloud Governance Traceability (findings → controls)

Backs **[Cloud-Governance-and-Compliance-Mapping.md](../../Cloud-Governance-and-Compliance-Mapping.md)**.
A traceability checker maps cloud findings to CIS / NIST 800-53 / CSA CCM / SOC 2 controls and reports
coverage + open (mandatory-first) controls. Before controls: non-compliant. After: covered.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps. **Illustrative mappings — NOT audit/legal
> advice;** real mappings depend on provider/baseline/scope (confirm with a qualified assessor).

## Files
| File | Role |
|---|---|
| `governance.py` | The checker: finding→control mapping + coverage/gap report (mandatory-first) |
| `vulnerable_posture.py` | ❌ findings with no controls → open mandatory (NIST/SOC 2) controls |
| `fixed_posture.py` | ✅ controls mapped to every obligation → full coverage |

## Run it
```bash
python3 vulnerable_posture.py   # => coverage 0%; MANDATORY NIST/SOC2 controls listed first
python3 fixed_posture.py        # => coverage 100%; no uncovered mandatory controls
```

## The point
Governance frameworks don't test the cloud — the attack pages do. Their value is **translation +
leverage**: an open SG becomes "a gap against NIST SC-7 + a CIS network item + SOC 2 Security," with an
owner and a mandatory/recommended flag. Verified framework facts (NIST 800-53 Rev 5 + Release 5.2.0 Aug
2025; FedRAMP Rev5 + 20x transition; CIS AWS Benchmark v6/v7 in 2026 with tooling lagging) live in the
page — re-verify CIS versions and the FedRAMP path per engagement, and keep FACT (citation) separate
from EVIDENCE (technical finding).
