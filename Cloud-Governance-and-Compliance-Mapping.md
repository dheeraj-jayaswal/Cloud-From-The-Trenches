# Cloud Governance & Compliance Mapping — Cloud Security Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Mobile, Cloud, AI/LLM & Agentic Security
>
> **Category:** Tying offensive cloud findings to governance obligations (the consultant/domain angle) · **Frameworks:** CIS Benchmarks · NIST SP 800-53 Rev. 5 · CSA Cloud Controls Matrix (CCM) · FedRAMP · SOC 2 (AICPA TSC) · (with MITRE ATT&CK Cloud as the technical taxonomy)
>
> **Severity:** N/A technically — but a finding that maps to a *mandatory* control (FedRAMP for a gov workload, a contractual SOC 2 criterion) carries far more business weight than "a misconfig." This page translates "we found an open security group" into "this is a gap against control X."
>
> **Real-world impact:** Clients increasingly want findings expressed as *which control they breach* and *who owns the risk*. A cloud finding mapped to CIS Benchmark items, NIST 800-53 controls, CSA CCM domains, FedRAMP baselines, and SOC 2 criteria becomes something an auditor, a board, and a regulator understand. This page is the bridge from the attack pages to governance, with the framework facts pinned to primary sources and dated — because several are mid-change.

> ⚠️ **Not legal/audit advice.** Jurisdiction, workload type (is it a federal system? a SOC 2-scoped service?), and provider change every obligation. Confirm the current framework text and your client's scope with qualified auditors/counsel before anything goes in a deliverable.

---

## 🧭 How To Read This Page

**Fundamentals → The Frameworks (verified) → Phase 1 (scope) → Phase 2 (map findings) → Phase 3 (report to owners) → Mapping Table → Tooling → Program → Build-a-Lab → Hands-On → Checklist → FACT summary → References.**

---

## 🟢 Start Here — Fundamentals

**The one idea:** governance frameworks don't test your cloud — *you* do (the attack pages). Their value to a tester is **translation and leverage**: mapping a technical finding to a named control tells the client how much it matters and who must act. An open `0.0.0.0/0` SG isn't just a misconfig; it maps to a CIS Benchmark recommendation, a NIST 800-53 SC/AC control, a CSA CCM domain, and (for a federal system) a FedRAMP baseline requirement.

**How the frameworks relate:**

```
CIS Benchmarks   Prescriptive, provider-specific config checks (the "do exactly this" layer).
NIST SP 800-53   Comprehensive control catalog (US federal baseline; the "what controls" layer).
CSA CCM          Cloud-specific control framework + mappings (the cloud-domain layer).
FedRAMP          US gov cloud authorization built ON 800-53 baselines (the "mandatory for gov" layer).
SOC 2 (AICPA)    Trust Services Criteria for service orgs (the "contractual assurance" layer).
```

---

## 📖 The Frameworks (verified this session — confirm per engagement)

```
CIS Benchmarks — FACT: Verified (fast-moving; confirm version)
  • Prescriptive, provider-specific hardening (CIS AWS/Azure/GCP/Kubernetes Foundations Benchmarks),
    Level 1 / Level 2 profiles.
  • CIS AWS Foundations Benchmark advanced quickly: v5.0.0 (2025), v6.0.0 (early 2026), v7.1.0
    (late 2026). TOOLING LAGS — e.g. AWS Security Hub CSPM supported up to v5.0.0 (Oct 2025). Confirm
    the benchmark version AND what your scanner implements.

NIST SP 800-53 Rev. 5 — FACT: Verified
  • "Security and Privacy Controls for Information Systems and Organizations"; Rev. 5 final Sep 2020.
  • Release 5.2.0 issued Aug 27, 2025 (focus on software-update/patch integrity; added mappings/
    crosswalks + OSCAL). Control baselines live in SP 800-53B; assessment procedures in SP 800-53A.

CSA Cloud Controls Matrix (CCM) — FACT: Likely (confirm current version)
  • Cloud-specific control framework (domains like IAM, DSP, logging) with mappings to other standards;
    CCM v4.x is the current generation. Confirm the exact version + the CAIQ at cloudsecurityalliance.org.

FedRAMP — FACT: Verified (actively transitioning)
  • US government cloud authorization; Rev5 baselines are built ON NIST 800-53 Rev. 5 (Low/Moderate/High).
  • "FedRAMP 20x" launched March 24, 2025 — a modern, automation-first authorization path; Phase 1 (Low)
    pilots 2025, Phase 2 (Moderate) pilot Nov 2025–Mar 2026, with the first full 20x certifications
    issued in 2026. Mid-transition from Rev5 to 20x — confirm the current path for the client.

SOC 2 (AICPA Trust Services Criteria) — FACT: Likely (confirm current TSC)
  • Service-org assurance; five Trust Services Categories: Security (the mandatory Common Criteria),
    Availability, Processing Integrity, Confidentiality, Privacy. Current TSC (2017, revised 2022) —
    confirm the edition. Type I (point-in-time) vs Type II (over a period).
```

> Facts confirmed against primary/authoritative sources this session (CIS, NIST CSRC, FedRAMP.gov). **Fast-moving** — CIS benchmark versions and FedRAMP's 20x transition especially — so re-verify before any deliverable.

---

## 🔍 Phase 1 — Scope

```
1. WORKLOAD TYPE: commercial SaaS? US federal (FedRAMP in scope)? regulated data (PII/health/finance)?
2. OBLIGATION DRIVERS: contractual (SOC 2 asked by customers)? regulatory? internal policy/CIS baseline?
3. PROVIDER(S): which CIS benchmark(s) apply (AWS/Azure/GCP/K8s)?
4. SCOPE boundary: which accounts/systems/data are in the assessment?
```

---

## 🔗 Phase 2 — Map Findings To Controls

```
For each technical finding (from the attack pages), record:
  • CIS Benchmark item(s) it fails (the prescriptive check).
  • NIST 800-53 control family/control (AC/IAM, SC/network+crypto, AU/logging, CM/config, SI, etc.).
  • CSA CCM domain.
  • FedRAMP relevance (if federal): which baseline control (= the 800-53 control) + impact level.
  • SOC 2 criterion (usually Security/Common Criteria; Availability/Confidentiality where relevant).
  • Whether it's MANDATORY (FedRAMP for a gov system / contractual SOC 2) vs recommended (CIS/voluntary).
```

---

## 📣 Phase 3 — Report To The Right Owner

```
• Translate each finding into: the control(s) it breaches, the owner, mandatory-vs-recommended status,
  and the business/audit/regulatory consequence.
• Keep technical EVIDENCE grade separate from the FACT grade on the control citation.
• Recommend confirmation with a qualified assessor/auditor for anything affecting an audit/authorization.
```

---

## 🗺️ Mapping Table (illustrative — verify per engagement)

| Finding (this repo) | CIS | NIST 800-53 | CSA CCM | SOC 2 |
|---|---|---|---|---|
| Public exposure / open SG (0.0.0.0/0) | CIS network items | SC-7 (boundary), AC-4 | IVS / network domain | Security (CC) |
| IAM privilege escalation / over-broad roles | CIS IAM items | AC-6 (least privilege), AC-2 | IAM domain | Security (CC) |
| Secrets in cloud / state | CIS IAM/logging | IA-5, SC-12/28 | DSP / cryptography | Security / Confidentiality |
| Object storage / data exposure | CIS storage items | AC-3, SC-28 | DSP | Confidentiality |
| No/weak logging & monitoring | CIS logging/monitoring | AU family | Logging & monitoring | Security (CC) |
| KMS key-policy over-broad decrypt | CIS KMS items | SC-12/13 | EKM / cryptography | Confidentiality |

> Illustrative only — exact items/controls depend on provider, baseline, and scope. Confirm with an assessor.

---

## 🧰 Tooling & Program

```
• Posture scanners mapped to frameworks — Prowler/ScoutSuite (CIS + others), AWS Security Hub / GCP
  SCC / Azure Defender (CIS + standards packs); map scanner findings to 800-53/CCM/SOC 2.
• Crosswalks — use published mappings (NIST 800-53 ↔ CSF/ISO; CSA CCM ↔ many) rather than hand-rolling.
• Program — a CIS baseline + continuous posture management as evidence for 800-53/SOC 2/FedRAMP;
  continuous red-teaming (the attack pages) as evidence for assessment/robustness controls.
```

---

## 🛡️ Program Recommendations

```
1. Scope first (workload type + obligation drivers) — it decides which frameworks bind vs inform.
2. Use published crosswalks; don't invent control mappings.
3. Treat posture scans + red-team findings as governance EVIDENCE, mapped to controls.
4. Date + version every citation; CIS versions and FedRAMP's 20x path are moving.
5. Separate "must (law/contract)" from "should (benchmark/voluntary)" in every report.
```

---

## 🧪 Build-a-Lab

```
• Build a findings→controls traceability matrix for a toy cloud estate: tag each finding with its CIS
  item, 800-53 control, CCM domain, SOC 2 criterion, and mandatory/recommended flag; compute coverage
  and list uncovered (esp. mandatory) controls. Then "implement controls" and show coverage close.
```

Illustrative mappings only; confirm real control mappings with a qualified assessor.

---

## 🧑‍💻 Hands-On — Governance Traceability Checker (gap → mapped → covered)

> 🧪 **Runnable lab:** [`labs/cloud-governance-mapping/`](labs/cloud-governance-mapping/) — clone-and-run (`vulnerable_posture.py` → `fixed_posture.py`), offline. A traceability checker mapping cloud findings → CIS/NIST-800-53/CCM/SOC2 and flagging uncovered (mandatory-first) controls. *(Illustrative — not audit advice.)*

**❌ Vulnerable posture** — findings exist, no controls mapped → the checker reports non-compliance:

```python
findings = [{"id":"public-exposure","controls":[]}, {"id":"iam-privesc","controls":[]}]
report = check(findings)      # each maps to CIS/800-53/CCM/SOC2 controls but has none implemented
# => uncovered: SC-7 (boundary), AC-6 (least privilege), CIS network/IAM items, SOC2 Security ...
```

**🎯 Prove it** — run the checker and see the open controls:

```bash
python3 vulnerable_posture.py   # => coverage 0%; lists mandatory (e.g. contractual SOC 2) gaps first
```

**✅ Fixed posture** — controls implemented + mapped → coverage closes:

```bash
python3 fixed_posture.py        # => coverage 100%; no uncovered mandatory controls
```

> The value is translation + leverage: an open SG becomes "a gap against NIST SC-7 + a CIS network item + SOC 2 Security," with the owner and mandatory/recommended status attached.

---

## ✅ Tester's / Consultant's Checklist

```
[ ] Scoped: workload type (federal? SOC 2?), obligation drivers, provider(s), assessment boundary
[ ] Mapped each finding to CIS item + 800-53 control + CCM domain + (FedRAMP baseline if federal) + SOC 2 criterion
[ ] Flagged each mandatory (FedRAMP/contractual SOC 2) vs recommended (CIS/voluntary)
[ ] Used published crosswalks, not hand-rolled mappings
[ ] Dated + versioned every citation (CIS version; FedRAMP Rev5 vs 20x; TSC edition)
[ ] Kept FACT (citation) separate from EVIDENCE (technical finding)
[ ] Recommended assessor/auditor confirmation for audit/authorization impact
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Verified (this session)** — NIST SP 800-53 Rev. 5 (final Sep 2020; Release 5.2.0 Aug 27 2025); FedRAMP Rev5 built on 800-53 Rev5 + "FedRAMP 20x" launched Mar 24 2025 (mid-transition); CIS AWS Foundations Benchmark advanced to v6.0.0 (2026)/v7.1.0 (late 2026) with tooling lagging (Security Hub ≤ v5.0.0 Oct 2025).
- **FACT: Likely (confirm)** — CSA CCM v4.x current; SOC 2 AICPA Trust Services Criteria (2017, revised 2022), five categories. Confirm exact versions at source.
- **Not legal/audit advice** — mappings depend on provider/baseline/scope; confirm with a qualified assessor.
- **EVIDENCE note** — keep the control citation (FACT) separate from the technical finding (EVIDENCE); CIS/FedRAMP move fast — re-verify versions per engagement.

---

## 📚 References (verify before quoting in client work)

- CIS Benchmarks (cisecurity.org) — AWS/Azure/GCP/Kubernetes Foundations Benchmarks (confirm current version).
- NIST SP 800-53 Rev. 5 + Release 5.2.0; SP 800-53A/B (csrc.nist.gov).
- CSA Cloud Controls Matrix (cloudsecurityalliance.org) — confirm CCM version + CAIQ.
- FedRAMP (fedramp.gov) — Rev5 baselines + FedRAMP 20x.
- AICPA Trust Services Criteria (SOC 2).
- Prowler / ScoutSuite / Security Hub / SCC / Defender (framework-mapped posture).
- Related: every attack page (finding source); MITRE ATT&CK Cloud (technical taxonomy).
