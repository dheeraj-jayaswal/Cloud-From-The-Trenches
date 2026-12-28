# Cross-Account Trust & Organization Attacks — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Mobile, Cloud, AI/LLM & Agentic Security
>
> **Category:** Trust between accounts/tenants & org-level controls · **MITRE ATT&CK:** Valid Accounts (Cloud) / Account Manipulation / Trusted Relationship *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)* · **Provider:** AWS Organizations/SCP/STS, Azure management groups, GCP org/folder IAM *(FACT: verify current behaviour)*
>
> **Severity:** High → Critical — a trust misconfig lets an attacker in one account (often an account they already control) pivot into *another* account or the whole organization. Blast radius is the organization, not a resource.
>
> **Real-world impact:** Cloud estates are many accounts bound by trust: cross-account `AssumeRole`, resource-based policies, organization structures with SCPs and delegated admins. When a role trusts too broadly (any account, no `ExternalId`), or a resource policy shares with "all", or an SCP doesn't actually constrain, an attacker crosses the boundary that was supposed to contain them. This page is the trust-graph assessment: who can assume what, from where, under what condition.

---

## 🧭 How To Read This Page

**Fundamentals → The Catalogue → Phase 1 (map trust) → Phase 2 (prove safely) → Phase 3 (impact & chains) → Real-World → Tooling → CVSS v4.0 (reasoned) → Remediation → Detection → Platform notes → Build-a-Lab → Hands-On → Checklist → FACT summary → References.**

---

## 🟢 Start Here — Fundamentals

**The one idea:** account boundaries only contain an attacker if the **trust** between accounts is tight. A role's *trust policy* (who may assume it) and a resource's *resource-based policy* (who may use it) are where cross-account access is granted — and they're frequently too broad. The confused-deputy problem (a role that any third party can assume, without a shared secret like `ExternalId`) is the classic trap. Assess the trust graph, not just each account in isolation.

**Why it's distinct from IAM privesc:** IAM privesc is escalation *within* an account. This is crossing *between* accounts/tenants, where the grant lives in a trust/resource policy and the attacker's starting point may be a totally different (even attacker-owned) account.

**Glossary:**

```
Trust policy          A role's AssumeRolePolicyDocument — WHO (which principals) may assume it.
Resource-based policy A policy on a resource (S3/KMS/Lambda/SNS/SQS/ECR) granting cross-account use.
Confused deputy       A role any third party can assume to act on your behalf; mitigated by ExternalId.
ExternalId            A shared secret in the trust condition proving the assumer is the intended party.
SCP                   Service Control Policy — an AWS Org guardrail that CAPS permissions (doesn't grant).
Delegated admin       An account granted admin for an org service — a high-value cross-account target.
Management account    The AWS Org root/management account — compromise = organization game over.
```

**The question per trust:**

```
1. WHO can assume this role / use this resource? (a specific account? "*"? an external party?)
2. Is there a CONDITION (ExternalId, source account/org, MFA) binding it to the intended party?
3. What does crossing yield — and does it reach the org/management account?
```

---

## 📖 The Catalogue (what goes wrong)

```
ROLE TRUST
  • Principal "*" or a wildcard account in a trust policy — anyone can assume.
  • Third-party role with NO ExternalId condition — confused deputy (any customer of the vendor can
    assume your role).
  • Trust to a personal/attacker-controllable account; stale trust to a decommissioned partner.
  • Over-broad aws:PrincipalOrgID / missing source-account/org conditions.

RESOURCE-BASED POLICY
  • S3/KMS/Lambda/SNS/SQS/ECR/Secrets policies granting cross-account (or "*") access.
  • KMS key policy letting another account decrypt (bypasses IAM) (→ Data-Services-and-KMS page).

ORGANIZATION
  • SCPs that don't actually constrain (allow-all, or not attached to the right OU).
  • Delegated admin / management-account exposure; org-wide roles (e.g. default
    OrganizationAccountAccessRole) reachable from a member account.
  • Identity-center / SSO permission sets granting broad cross-account access.
```

---

## 🔍 Phase 1 — Map The Trust Graph

```
1. Enumerate roles + their TRUST policies across accounts: who can assume each (principals + conditions).
2. Enumerate resource-based policies granting cross-account/"*" access (S3/KMS/Lambda/SNS/SQS/ECR/Secrets).
3. Map the org: accounts, OUs, SCPs (do they actually cap?), delegated admins, the management account,
   org-wide roles.
4. Identify edges FROM an account you (or an attacker) could control INTO a more valuable account,
   especially toward the management account.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Analysis first: show the trust/resource policy grants the cross-account edge (principal "*" / no
  ExternalId / wildcard) → VERIFIED-by-analysis of the policy document.
• Demonstrate reachably + safely: from a SANDBOX account YOU own (standing in for the attacker's
  account), assume the over-trusting role / use the shared resource and show you get credentials /
  access — then STOP (don't act on real data). Two own accounts, like BOLA testing.
• For ExternalId/confused-deputy: show assumption succeeds WITHOUT the expected ExternalId.
• Grade by where the edge lands (member account vs management account).
```

> Prove the edge with the policy document (analysis) and, where you can, by assuming the role from an account you own — reaching the credentials is the proof. Never pivot into real production data to "demonstrate" it.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Over-trusting role → cross-account takeover
  Role trusts "*"/any account with no condition → attacker's account assumes it → access in the victim
  account (scope = that role's permissions → often admin).
Chain B — Confused deputy (no ExternalId)
  A vendor integration role any of the vendor's customers can assume → one malicious customer reaches
  your account.
Chain C — Member → management account
  A reachable org-wide role / OrganizationAccountAccessRole / delegated-admin path → management account
  → control of EVERY account (org game over).
Chain D — KMS/resource policy → data
  Cross-account KMS decrypt or S3 resource policy → read data in another account bypassing IAM
  (→ Data-Services-and-KMS, Object-Storage pages).
Chain E — SCP gap → unconstrained
  An SCP assumed to cap permissions doesn't (misattached/allow-all) → actions proceed unchecked.
```

---

## 🌍 Real-World Incidents

```
Confused-deputy / third-party role trust
  Missing-ExternalId confused-deputy issues in cross-account/third-party integrations are well
  documented (and why ExternalId exists). FACT: Likely as a class — cite the specific advisory/write-up.
Cross-account resource-policy exposure
  Over-broad resource-based policies (S3/KMS/etc.) granting unintended cross-account access appear in
  public research. FACT: Likely as a class — confirm the specific case.
```

> Cross-account trust is a policy-analysis class with known patterns (ExternalId, org-role reachability). Cite the specific source; don't assert one from memory.

---

## 🧰 Tooling & Automation

```
• Trust-graph analysis — pmapper (cross-account edges), CloudFox, PMapper/PrincipalMapper, Access
  Analyzer (IAM Access Analyzer flags external/public access), ScoutSuite/Prowler.
• Org review — list SCPs + attachments, delegated admins, org-wide roles; confirm SCPs actually cap.
• Resource-policy review — Access Analyzer findings for S3/KMS/Lambda/SNS/SQS/ECR/Secrets.
```

> Version-aware: record provider/tool versions; IAM Access Analyzer coverage and org features change. Analysis-first; demonstrate assumption only from accounts you own.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain C** (a member-account foothold can reach an org-wide admin role → management account):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N / AC:L / AT:P  remote via STS; Present precondition = the reachable org-wide trust edge.
  PR:L                attacker needs a foothold in a member account.
  UI:N                no victim interaction.
  VC/VI/VA:H          management-account control → full impact across the org.
  SC/SI/SA:H          subsequent systems = every account in the organization.
```

> EVIDENCE: reasoned, not official. Score by **where the edge lands**: a cross-account read is high; reaching the **management account** is organization-wide critical. A confused-deputy with no ExternalId is scored by the trusting role's permissions. Analysis-proven = STRONG SIGNAL; assume-from-your-own-account demo = VERIFIED.

---

## 🛡️ Remediation

```
1. Tighten trust policies. Trust only specific accounts/roles, never "*"; add conditions
   (aws:SourceAccount / aws:SourceArn / aws:PrincipalOrgID) scoped correctly.
2. Always use ExternalId for third-party roles. Mitigates confused deputy; rotate/secret it.
3. Lock resource-based policies. No "*"/unintended cross-account on S3/KMS/Lambda/SNS/SQS/ECR/Secrets;
   use IAM Access Analyzer to find external access.
4. Protect the organization. Guard the management account (minimal use, MFA, no workloads); restrict
   org-wide roles (OrganizationAccountAccessRole) reachability; verify SCPs actually attach + cap;
   govern delegated admins + SSO permission sets least-privilege.
5. Continuous external-access detection. Access Analyzer + alerts on trust-policy / resource-policy
   changes granting external access.
```

---

## 📡 Detection & Logging

```
• Alert on trust-policy (UpdateAssumeRolePolicy) + resource-policy changes granting external/"*" access.
• IAM Access Analyzer findings for external/public access (roles, S3, KMS, etc.).
• Alert on AssumeRole from unexpected accounts, use of org-wide roles, management-account activity, SCP
  detaches.
```

---

## 🧩 Platform Notes

```
• AWS — STS AssumeRole trust policies + ExternalId; Organizations/SCPs (cap, not grant); IAM Access
  Analyzer; OrganizationAccountAccessRole; Identity Center permission sets.
• Azure — management groups + Azure Policy; cross-tenant access settings / B2B; Lighthouse delegated
  access (cross-tenant) is a high-value trust path.
• GCP — org/folder/project IAM inheritance; cross-project service-account impersonation (→ GCP-IAM
  page); org policies.
```

---

## 🧪 Build-a-Lab

```
• Two sandbox accounts you own: create a role in account A trusting account B with no ExternalId /
  Principal "*"; from B, assume it and get creds; then scope the trust to B + add an ExternalId and
  show assumption without the ExternalId fails.
• Share an S3/KMS resource policy cross-account, confirm access, then lock it + use Access Analyzer.
```

Your own accounts; assume only from accounts you control; stop at credentials; don't touch real data.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/cross-account-trust/`](labs/cross-account-trust/) — clone-and-run (`vulnerable_trust.py` → `fixed_trust.py`), offline; a trust-policy evaluator (no cloud).

**❌ Vulnerable** — a role trust policy any account can assume, with no `ExternalId`:

```python
TRUST = {"Principal": {"AWS": "*"}, "Condition": {}}     # BUG: anyone can assume; confused deputy
```

**🎯 Prove it** — an attacker-controlled account assumes the role (and nothing blocks it):

```bash
python3 vulnerable_trust.py
# assume as account 999999999999 (attacker) -> ALLOWED (Principal "*" , no ExternalId)
# EVIDENCE: VERIFIED-by-analysis; a demo from an account you own confirms the edge.
```

**✅ Fixed** — trust a specific account + require an `ExternalId`:

```python
TRUST = {"Principal": {"AWS": "arn:aws:iam::111111111111:root"},
         "Condition": {"StringEquals": {"sts:ExternalId": "lab-shared-secret"}}}
# assume as 999999999999 -> DENIED; assume as 111111111111 WITHOUT ExternalId -> DENIED
```

> Score by where the edge lands (member vs management account). Trust specific principals, always use `ExternalId` for third-party roles, and lock resource-based policies.

---

## ✅ Tester's Checklist

```
[ ] Enumerated role TRUST policies across accounts (principals + conditions)
[ ] Flagged Principal "*" / wildcard accounts / missing ExternalId (confused deputy)
[ ] Enumerated resource-based policies granting cross-account/"*" (S3/KMS/Lambda/SNS/SQS/ECR/Secrets)
[ ] Mapped the org: SCPs (actually capping?), delegated admins, org-wide roles, management account
[ ] Found edges from a controllable account toward a more valuable / management account
[ ] Proved via policy analysis + (where possible) assuming from an account YOU own; stopped at creds
[ ] Graded by where the edge lands; scored CVSS (management account = org-wide critical)
[ ] Mapped to MITRE ATT&CK (valid accounts / trusted relationship); used IAM Access Analyzer
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — confused-deputy (missing ExternalId) and over-broad cross-account resource/trust policies as documented classes; cite the specific advisory in a deliverable.
- **FACT: Verify per org** — SCP semantics, org-wide role names/reachability, and cross-tenant settings differ; confirm actual config.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — analysis of the trust/resource policy = STRONG SIGNAL; assuming the role from an account you own = VERIFIED; grade by where the edge lands.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Valid Accounts (Cloud) / Trusted Relationship / Account Manipulation (map IDs).
- AWS — STS AssumeRole & ExternalId (confused-deputy) docs; Organizations/SCPs; IAM Access Analyzer; OrganizationAccountAccessRole.
- Azure cross-tenant access settings / Lighthouse; GCP org/folder IAM & cross-project impersonation.
- pmapper / CloudFox / ScoutSuite / Prowler documentation.
- Related: IAM-Privilege-Escalation · GCP-IAM-and-Service-Account-Abuse · Data-Services-and-KMS-Abuse · Cross-Surface-Chains.
