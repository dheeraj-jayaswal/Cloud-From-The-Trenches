<div align="center">

# ☁️ Cloud From The Trenches
### Offensive Security Field Notes — AWS, Azure, GCP & Kubernetes

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Dheeraj%20Kumar%20Jayaswal-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/dheerajkumarjayaswal)
[![Location](https://img.shields.io/badge/Location-Dublin%2C%20Ireland-FF6B6B?style=for-the-badge&logo=googlemaps&logoColor=white)](https://github.com/dheeraj-jayaswal)
[![Experience](https://img.shields.io/badge/Experience-16%2B%20Years%20IT-2ECC71?style=for-the-badge)](https://linkedin.com/in/dheerajkumarjayaswal)
[![Focus](https://img.shields.io/badge/Focus-Cloud%20%7C%20Container%20%7C%20K8s%20Security-0099E5?style=for-the-badge)](https://github.com/dheeraj-jayaswal)

</div>

---

## 📌 What This Repository Actually Is

This repo is my **practical offensive-security reference for cloud environments** — how I actually test AWS, Azure, GCP, and Kubernetes on authorized engagements. Same lens as the rest of my work: understand *why* the platform behaves the way it does (and what its defaults really are), then find where a real account gets compromised.

Cloud isn't a single Top-10 list, so this repo is organised by **attack surface** and mapped to the frameworks that actually fit each one:

- **MITRE ATT&CK** — Cloud (IaaS / Identity / SaaS) and Containers matrices (techniques referenced by name; IDs confirmed per engagement).
- **CIS Benchmarks** (AWS / Azure / GCP / Kubernetes) — the configuration baseline findings map against.
- **CSA Cloud Controls Matrix (CCM)** and **provider security docs** — control and default references.

> **Scope & ethics:** Everything here is for **authorized testing on cloud accounts/subscriptions/projects you own or have explicit written permission to assess**. Cloud testing can trip provider abuse monitoring and affect shared infrastructure — stay inside scope, prefer read-only enumeration, and never touch another tenant.

---

## 🧭 How This Fits With My Other Repos

| Repository | What's in it |
|---|---|
| **[Cloud-From-The-Trenches](https://github.com/dheeraj-jayaswal/Cloud-From-The-Trenches)** *(this repo)* | Offensive testing of AWS/Azure/GCP + containers/Kubernetes — mapped to MITRE ATT&CK Cloud, CIS Benchmarks, CSA CCM |
| [AI-LLM-From-The-Trenches](https://github.com/dheeraj-jayaswal/AI-LLM-From-The-Trenches) | Offensive testing of LLM, RAG & agentic systems — OWASP LLM 2026, Agentic ASI 2026, MITRE ATLAS |
| [AppSec-From-The-Trenches](https://github.com/dheeraj-jayaswal/AppSec-From-The-Trenches) | Pentest tools & web methodology reference |
| [API-From-The-Trenches](https://github.com/dheeraj-jayaswal/API-From-The-Trenches) | Deep-dive API security — OWASP API Top 10, BOLA, JWT, GraphQL |
| [From-Dev-To-Attacker](https://github.com/dheeraj-jayaswal/From-Dev-To-Attacker) | Vulnerability field journal from a developer's lens |
| [Bug-Bounty-Hunting-Companion](https://github.com/dheeraj-jayaswal/Bug-Bounty-Hunting-Companion) | Disclosed bug bounty reports as reproducible checklists |
| [CICD-Goat-Vapt-Writeup](https://github.com/dheeraj-jayaswal/CICD-Goat-Vapt-Writeup) | Full VAPT writeup against OWASP CICD-Goat |
| [Pentest-Engagement-Playbook](https://github.com/dheeraj-jayaswal/Pentest-Engagement-Playbook) | Scoping, ROE, severity rationale, reporting templates |
| [From-Pentester-To-Red-Teamer](https://github.com/dheeraj-jayaswal/From-Pentester-To-Red-Teamer) | Roadmap for moving from Web/API into Red Teaming |
| [DarkWeb-From-The-Trenches](https://github.com/dheeraj-jayaswal/DarkWeb-From-The-Trenches) | Threat intelligence & dark web OSINT methodology |
| [.pcap-Arsenal](https://github.com/dheeraj-jayaswal/.pcap-Arsenal) | Packet captures organized by protocol |
| [From-Zero-To-CVE](https://github.com/dheeraj-jayaswal/From-Zero-To-CVE) | My end-to-end playbook for taking a vulnerability from discovery to a published CVE with verified credit — CNA routing, responsible disclosure, GHSA/VulDB/MITRE CNA-LR submission walkthroughs, honest FACT/EVIDENCE grading, and copy-paste templates |

---

## 🗂️ Index — Attack-Surface Pages

Each page is a self-contained field note: fundamentals → enumerate → prove safely → impact & chains → real-world incidents → tooling → a CVSS v4.0 assessment with reasoning → remediation → detection → build-a-lab → checklist.

### Identity & Access

| Topic | Page |
|---|---|
| IAM Privilege Escalation (AWS / Azure / GCP) | [IAM-Privilege-Escalation.md](IAM-Privilege-Escalation.md) |
| Azure Entra ID (Azure AD) attacks | [Azure-Entra-ID-Attacks.md](Azure-Entra-ID-Attacks.md) |
| GCP IAM & service-account abuse | [GCP-IAM-and-Service-Account-Abuse.md](GCP-IAM-and-Service-Account-Abuse.md) |

### Compute & Metadata

| Topic | Page |
|---|---|
| Cloud Metadata & SSRF-to-Cloud (IMDS/IMDSv2, Azure/GCP metadata) | [Cloud-Metadata-and-SSRF.md](Cloud-Metadata-and-SSRF.md) |
| Serverless (Lambda / Functions / Cloud Run) abuse | [Serverless-Abuse.md](Serverless-Abuse.md) |

### Storage & Data

| Topic | Page |
|---|---|
| Object storage exposure (S3 / Blob / GCS) & snapshots | [Object-Storage-Exposure.md](Object-Storage-Exposure.md) |
| Secrets in cloud (KMS, Secrets Manager, params, env) | [Secrets-In-Cloud.md](Secrets-In-Cloud.md) |

### Containers & Kubernetes

| Topic | Page |
|---|---|
| Kubernetes RBAC, workload identity & container escape | [Kubernetes-RBAC-and-Container-Escape.md](Kubernetes-RBAC-and-Container-Escape.md) |
| Registry & image supply chain | [Registry-and-Image-Supply-Chain.md](Registry-and-Image-Supply-Chain.md) |

### Detection & Movement

| Topic | Page |
|---|---|
| Logging, detection evasion & persistence (CloudTrail/Defender/SCC) | [Logging-Detection-Evasion-and-Persistence.md](Logging-Detection-Evasion-and-Persistence.md) |
| Cross-surface chains (SSRF→cloud→AD, CI/CD→cloud) | [Cross-Surface-Chains.md](Cross-Surface-Chains.md) |

### Beyond the Core — deeper offensive topics

Surfaces the core attack-surface list folds together, broken out to the depth a real cloud red-team engagement needs.

| Topic | Page |
|---|---|
| Public exposure & network misconfiguration (0.0.0.0/0, public DBs/snapshots, peering) | [Public-Exposure-and-Network-Misconfig.md](Public-Exposure-and-Network-Misconfig.md) |
| Cross-account trust & organization attacks (AssumeRole, confused deputy/ExternalId, SCPs) | [Cross-Account-Trust-and-Organization-Attacks.md](Cross-Account-Trust-and-Organization-Attacks.md) |
| CI/CD → cloud OIDC federation abuse (over-permissive `sub`/`aud` trust conditions) | [CICD-OIDC-Federation-to-Cloud.md](CICD-OIDC-Federation-to-Cloud.md) |
| Data services & KMS key-policy abuse (cross-account decrypt, snapshot/export exfil) | [Data-Services-and-KMS-Abuse.md](Data-Services-and-KMS-Abuse.md) |
| IaC & Terraform attacks (state secrets, malicious modules, `local-exec` provisioners) | [IaC-and-Terraform-Attacks.md](IaC-and-Terraform-Attacks.md) |
| Cloud governance & compliance mapping (CIS · NIST 800-53 · CSA CCM · FedRAMP · SOC 2) | [Cloud-Governance-and-Compliance-Mapping.md](Cloud-Governance-and-Compliance-Mapping.md) |

---

## 📚 Frameworks & Standards Referenced

Every identifier is labeled for confidence: **FACT: Verified** (confirmed against a primary source), **FACT: Likely** (strong secondary corroboration), **FACT: Unverified**.

| Framework | Use | Confidence |
|---|---|---|
| MITRE ATT&CK (Cloud: IaaS/Identity/SaaS, + Containers) | Technique mapping — referenced by name; `Txxxx` IDs confirmed per engagement | FACT: Likely |
| CIS Benchmarks (AWS / Azure / GCP / Kubernetes) | Configuration baseline | FACT: Likely — use the current benchmark version |
| CSA Cloud Controls Matrix (CCM) | Control mapping | FACT: Likely |
| Provider security docs (AWS / Azure / GCP) | Defaults & control behaviour | FACT: Verify — provider defaults change; re-confirm per engagement |

> **Note on currency:** cloud provider defaults change often and silently — e.g. S3 Block Public Access on new buckets (since Apr 2023) and the account-level IMDSv2 default (since Mar 2024, opt-in). Always confirm the *current* default and the *account's actual* configuration; never assume a default is in force.

---

## 🧪 How I Test (Methodology Shape)

1. **Enumerate before you exploit** — identity, permissions, exposed resources, and the account's *actual* config (not the documented default). Read-only first.
2. **Think in identities and trust** — cloud compromise is usually an IAM graph problem: who can assume/pass/modify what. Map the paths from your foothold to admin.
3. **Prove safely & reversibly** — a benign marker, a read-only call, a resource you created. Cloud actions are logged and can be destructive or costly.
4. **Chain across surfaces** — the real impact crosses boundaries: SSRF→metadata→role, CI/CD→deploy creds→cloud, cloud→on-prem/AD via hybrid identity.
5. **Grade honestly** — **EVIDENCE: VERIFIED / STRONG SIGNAL / WEAK SIGNAL / THEORETICAL** on findings, kept separate from **FACT** confidence on any framework/CVE/default claim.

---

## 👤 About Me

- 👤 **Name** — Dheeraj Kumar Jayaswal
- 🌍 **Location** — Dublin, County Dublin, Ireland
- 💼 **Role** — Principal Penetration Testing Consultant | VikingCloud (previously Technology Lead – Offensive Security, Infosys Limited)
- 🎯 **Primary Focus** — Web Application, API, Cloud & AI/LLM Security — Offensive Security Consulting
- 🔎 **Edge** — Started as a full-stack developer (ASP.NET / SQL Server) — I think like a developer and attack like a hacker
- 🎓 **Pursuing** — OSCP (OffSec) · OSED (OffSec) → OSCE3
- 🏢 **Domains** — Income Tax · Banking · Retail · E-commerce · Freight Logistics · Education
- 📝 **Sharing** — Enterprise pentest field notes, methodology, and practical write-ups from real-world engagements

---

## 🏅 Certifications

| Certification | Issuer | Status |
|---|---|---|
| Certified Ethical Hacker (CEH) | EC-Council | ✅ 2021 |
| AWS Certified Solutions Architect – Associate | Amazon Web Services | ✅ 2022 |
| AWS Certified Cloud Practitioner | Amazon Web Services | ✅ 2022 |
| Executive Certificate in Cyber Security | IIT Kanpur | ✅ 2026 |
| OSWE — OffSec Web Expert (OSCE3 track) | OffSec | ✅ 2026 |
| OSEP — OffSec Experienced Penetration Tester | OffSec | ✅ 2026 |
| CRTP — Certified Red Team Professional | Altered Security | ✅ 2026 |
| CRTL — Certified Red Team Lead | Zero-Point Security (Fortra) | ✅ 2026 |
| CRTO — Certified Red Team Operator | Zero-Point Security (Fortra) | ✅ 2026 |

**Future direction — Red Teaming:** OSCP · OSED · CRTE (→ OSCE3)

---

## 📄 License

[![License](https://img.shields.io/badge/license-CC%20BY%204.0-blue)](LICENSE.md)
[![Last Commit](https://img.shields.io/github/last-commit/dheeraj-jayaswal/Cloud-From-The-Trenches)](https://github.com/dheeraj-jayaswal/Cloud-From-The-Trenches/commits/main)

Written content licensed under CC BY 4.0 — see [LICENSE.md](LICENSE.md). Provider, product, and tool names belong to their respective owners.

⭐ If this helped you, consider starring the repo — it helps others find it too.

---

## 🤝 Connect

[LinkedIn](https://linkedin.com/in/dheerajkumarjayaswal) — open to consulting, collaboration, and security discussions.

---

## 🔗 References

- [MITRE ATT&CK — Cloud Matrix](https://attack.mitre.org/matrices/enterprise/cloud/) · [Containers Matrix](https://attack.mitre.org/matrices/enterprise/containers/)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
- [CSA Cloud Controls Matrix](https://cloudsecurityalliance.org/research/cloud-controls-matrix)
- AWS / Azure / GCP security documentation (confirm current defaults)

---

<div align="center">

*Cloud compromise is an IAM graph problem wearing a thousand service names.*

**#CloudSecurity · #AWS · #Azure · #GCP · #Kubernetes · #RedTeam · #OffensiveSecurity**

</div>
