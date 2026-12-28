# Public Exposure & Network Misconfiguration — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Mobile, Cloud, AI/LLM & Agentic Security
>
> **Category:** Internet-facing attack surface & network trust · **MITRE ATT&CK:** Exploit Public-Facing Application / External Remote Services *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)* · **CIS / Provider:** security-group/NSG/firewall, public-snapshot/AMI, DB exposure benchmarks *(FACT: verify current defaults)*
>
> **Severity:** Medium → Critical — a single over-open security group or a public database is often the shortest path from the internet to crown-jewel data, with no exploit required.
>
> **Real-world impact:** The fastest cloud compromises rarely start with a clever exploit — they start with something that should never have been reachable: a management port open to `0.0.0.0/0`, a database with a public endpoint, a world-shared EBS snapshot or AMI, an unauthenticated admin console. This page is the external-attack-surface sweep: what's reachable from the internet (or from an over-trusting peer network), and whether it should be.

---

## 🧭 How To Read This Page

**Fundamentals → The Catalogue → Phase 1 (map exposure) → Phase 2 (prove safely) → Phase 3 (impact & chains) → Real-World → Tooling → CVSS v4.0 (reasoned) → Remediation → Detection → Platform notes → Build-a-Lab → Hands-On → Checklist → FACT summary → References.**

---

## 🟢 Start Here — Fundamentals

**The one idea:** in cloud, "the network" is software — a security group, an NSG rule, a firewall, a public IP toggle, a resource-sharing flag. Mistakes are one API call wide, propagate via templates, and expose things instantly to the whole internet. The question is simply: **what is reachable, by whom, and should it be?** Attackers enumerate this constantly, because an open door beats a zero-day.

**Why it's distinct from the other pages:** IAM/secrets/storage assume you're already talking to the service. This page is about *reachability* — whether an attacker can even get to the endpoint from outside, before any auth. A private, well-IAM'd database is fine; the same database with a public endpoint and a `0.0.0.0/0` rule is a breach waiting to happen.

**Glossary:**

```
Security Group / NSG   Stateful virtual firewall on an instance/subnet (AWS SG, Azure NSG, GCP firewall).
0.0.0.0/0 (::/0)       "The entire internet" as a source — the classic over-open rule.
Public endpoint        A service assigned a public IP / public DNS (RDS public access, etc.).
Snapshot / AMI sharing Disk snapshots / machine images shared publicly or to all accounts.
VPC peering / transit  Network trust between VPCs/accounts — over-broad peering extends blast radius.
Management ports       SSH(22), RDP(3389), DB(3306/5432/6379/9200/27017), Kubernetes API(6443), etc.
```

**The question per resource:**

```
1. Is it REACHABLE from the internet (public IP + an allow rule) or from an over-trusting peer?
2. Is it something that should be PRIVATE (DB, admin, management port, internal API)?
3. Is it AUTH'd and patched — or is reachability the only thing between it and an attacker?
```

---

## 📖 The Catalogue (what goes wrong)

```
SECURITY GROUP / FIREWALL
  • 0.0.0.0/0 to management ports (22/3389), databases (3306/5432/6379/9200/27017), K8s API (6443).
  • Over-broad egress enabling exfil/C2 and metadata reach (ties to SSRF/metadata).
  • "temporary" wide rules left in place; rules referencing huge CIDRs.

PUBLIC ENDPOINTS / SHARING
  • RDS/Redis/Elasticsearch/Mongo with a public endpoint.
  • EBS snapshots / RDS snapshots / AMIs shared publicly or to "all".
  • Public IPs auto-assigned to workloads that don't need them.
  • Unauthenticated admin consoles / dashboards (Kibana, Grafana, Jenkins, Airflow, actuators).

NETWORK TRUST
  • Over-broad VPC peering / transit gateway / shared VPC extending reach across accounts.
  • Load balancers / API gateways exposing internal services without auth.
  • IPv6 rules forgotten while IPv4 is locked down (or vice-versa).
```

---

## 🔍 Phase 1 — Map The Exposure

```
1. Enumerate internet-facing assets: public IPs, public DNS, load balancers, public endpoints
   (ScoutSuite/Prowler/native describe calls).
2. For each: which ports/sources are allowed? Flag 0.0.0.0/0 (and ::/0) to sensitive ports.
3. Find public sharing: snapshots/AMIs shared publicly/all; public buckets (→ Object-Storage page).
4. Find unauth services behind the exposure (admin consoles, dashboards, DBs).
5. Map network trust: peering/transit/shared-VPC that extends reach beyond the obvious perimeter.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Config evidence first: screenshot/record the SG rule (0.0.0.0/0 → 3306) / public-endpoint flag /
  public snapshot — that's VERIFIED-by-analysis without touching anything.
• Reachability, benign: from an external host you control, a benign TCP connect / banner grab to the
  exposed port proves it's internet-reachable (no exploitation) → VERIFIED reachable.
• Unauth access: if a service answers without auth, demonstrate read of a CANARY you planted (your
  own data) → VERIFIED; never pull real data.
• Don't exploit/alter the service — reachability + lack of auth is the finding; stop there.
```

> Reachability is the proof. A TCP connect or an unauthenticated banner/landing page confirms exposure without exploiting anything. Use a canary for any "I could read data" claim, and never touch real data.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Open DB port → data breach
  0.0.0.0/0 → 5432/6379/9200 + weak/no auth → direct read of the database from the internet.
Chain B — Open management port → host compromise → metadata → cloud
  0.0.0.0/0 → 22/3389 → credential attack/known CVE → instance role via metadata (→ Metadata page) → cloud.
Chain C — Public snapshot/AMI → data + secrets
  Public EBS/RDS snapshot → restore in attacker account → read filesystem/DB incl. secrets (→ Secrets page).
Chain D — Unauth console → RCE / pivot
  Exposed Jenkins/Airflow/actuator → code execution or credential/token theft → pivot.
Chain E — Over-broad peering → lateral across accounts
  A compromised peer network reaches "internal" services that assumed network isolation.
```

---

## 🌍 Real-World Incidents

```
Public databases & snapshots
  Internet-exposed Elasticsearch/Redis/Mongo and public EBS/RDS snapshots causing mass data exposure
  are a long-documented class. FACT: Likely as a class — cite the specific breach/report you use.
Open management ports → intrusion
  0.0.0.0/0 SSH/RDP as an initial-access vector is ubiquitous in IR reports. FACT: Likely as a class —
  confirm the specific case.
```

> Exposure breaches are a config class with many public cases. Cite the specific incident you reference; don't assert one from memory.

---

## 🧰 Tooling & Automation

```
• Config review — ScoutSuite / Prowler / CloudMapper / native describe-security-groups, public-access
  checks; CIS benchmark scans.
• External view — your own external host + nmap/masscan (scoped, authorised) for reachability/banners;
  check both IPv4 and IPv6.
• Continuous — cloud-native (AWS Config rules, Security Hub, GCP SCC, Azure Defender) to flag
  0.0.0.0/0 and public sharing.
```

> Version-aware: provider defaults change (e.g. default public-access blocks); record them. External scanning must be in-scope and authorised.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain A** (a production database reachable from `0.0.0.0/0` on 5432 with weak auth):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N / AC:L / AT:N  internet-reachable, straightforward, no special conditions.
  PR:N / UI:N          unauthenticated from the internet.
  VC/VI/VA:H           direct DB read/write/availability impact on production data.
  SC/SI/SA:H           subsequent systems = whatever the DB + any pivot reaches.
```

> EVIDENCE: reasoned, not official. Score by **what's exposed × whether auth stands behind it**. A public endpoint with strong auth + patching is far lower than one with weak/no auth. An open *management* port's score depends on the next hop (host → metadata → cloud). Reachability alone (service well-authed/patched) is a weakness to fix, not an instant critical.

---

## 🛡️ Remediation

```
1. Default-deny ingress. No 0.0.0.0/0 (or ::/0) to management ports, databases, or K8s API; restrict
   to known CIDRs/bastions/VPN; use SSM/IAP-style access instead of open SSH/RDP.
2. Keep data services private. No public endpoints for DB/cache/search; reach them only from within
   the VPC; put public apps behind an authenticated gateway/LB.
3. Lock down sharing. No public snapshots/AMIs; audit and revoke public/all-account sharing; private
   by default.
4. Minimise public IPs + egress. Don't auto-assign public IPs; restrict egress (also blunts
   SSRF→metadata and C2).
5. Scope network trust. Least-privilege peering/transit; don't assume network isolation = security.
6. Continuous guardrails. Config rules / Security Hub / SCC / Defender to detect + auto-remediate
   0.0.0.0/0 and public sharing; CIS benchmark as a baseline.
```

---

## 📡 Detection & Logging

```
• Alert on security-group/NSG/firewall changes opening 0.0.0.0/0 to sensitive ports, and on
  snapshot/AMI public-sharing events.
• Continuous posture scans (Config/Security Hub/SCC/Defender/CIS) with auto-remediation where safe.
• Flow logs / external scan correlation to spot newly-reachable services.
```

---

## 🧩 Platform Notes

```
• AWS — Security Groups (stateful) + NACLs (stateless); EBS/RDS snapshot & AMI sharing; block public
  access settings; use SSM Session Manager over open SSH.
• Azure — NSGs + Azure Firewall; public IP + service endpoints/private endpoints; Defender for Cloud
  exposure alerts; use Bastion over open RDP.
• GCP — VPC firewall rules (default-deny ingress) + hierarchical firewall; IAP for SSH/RDP; SCC
  exposure findings.
```

---

## 🧪 Build-a-Lab

```
• In your own account: open a test SG to 0.0.0.0/0 on a DB port with a canary DB; confirm external
  reachability from a host you own; then restrict to a bastion CIDR + private endpoint and show it's
  unreachable. Repeat with a publicly-shared snapshot → private.
• Stand up an unauth dashboard behind a public LB, then put it behind auth.
```

Your own account/hosts; authorised external scanning only; canary data; reachability not exploitation.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/public-exposure-network/`](labs/public-exposure-network/) — clone-and-run (`vulnerable_exposure.py` → `fixed_exposure.py`), offline; a security-group + public-sharing evaluator (no cloud).

**❌ Vulnerable** — a security group open to the world on a DB port + a publicly-shared snapshot:

```python
SG = [{"port": 5432, "source": "0.0.0.0/0"}]           # BUG: Postgres open to the internet
SNAPSHOT = {"id": "snap-lab", "shared_with": "all"}     # BUG: public snapshot
```

**🎯 Prove it** — the evaluator flags internet-reachable sensitive ports + public sharing:

```bash
python3 vulnerable_exposure.py
# EXPOSED: tcp/5432 reachable from 0.0.0.0/0 ; PUBLIC SNAPSHOT snap-lab -> anyone can restore
# EVIDENCE: VERIFIED-by-analysis (config). A benign external TCP connect would confirm reachability.
```

**✅ Fixed** — restrict the source to a bastion CIDR + make the snapshot private:

```python
SG = [{"port": 5432, "source": "10.0.1.0/24"}]          # bastion/VPC only; no 0.0.0.0/0 to the DB
SNAPSHOT = {"id": "snap-lab", "shared_with": "private"}
# evaluator: no internet-reachable sensitive ports; no public sharing
```

> Reachability is the finding; grade by what's exposed × whether auth stands behind it. Default-deny ingress, keep data services private, kill public sharing.

---

## ✅ Tester's Checklist

```
[ ] Enumerated internet-facing assets (public IPs/DNS/LBs/public endpoints), IPv4 AND IPv6
[ ] Flagged 0.0.0.0/0 (::/0) to management ports / DBs / K8s API
[ ] Found public snapshots/AMIs and public resource sharing
[ ] Found unauthenticated services behind the exposure (consoles/dashboards/DBs)
[ ] Mapped peering/transit/shared-VPC trust extending reach
[ ] Proved reachability benignly (TCP connect/banner); canary for any data-read claim; no exploitation
[ ] Graded by exposure × auth-behind-it; scored CVSS accordingly (open mgmt port → next-hop impact)
[ ] Mapped to MITRE ATT&CK (public-facing/remote-services) + CIS network benchmarks (IDs confirmed)
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — public DB/snapshot exposure and open management ports as documented initial-access classes; cite the specific breach in a deliverable.
- **FACT: Verify per account** — provider defaults for public access/sharing change; confirm actual config.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — prove reachability (connect/banner) + config; never exploit the service; grade by exposure × auth-behind-it, not reachability alone.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Exploit Public-Facing Application; External Remote Services (map IDs).
- CIS Benchmarks (network/security-group sections); provider security-group/NSG/firewall + snapshot-sharing docs.
- AWS Security Hub / Config; GCP Security Command Center; Azure Defender for Cloud.
- ScoutSuite / Prowler / CloudMapper documentation.
- Related: Cloud-Metadata-and-SSRF · Object-Storage-Exposure · Secrets-In-Cloud · Cross-Surface-Chains.
