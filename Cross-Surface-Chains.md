# Cross-Surface Chains (SSRF→Cloud→AD, CI/CD→Cloud) — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Multi-surface attack chains across app → cloud → identity → on-prem · **MITRE ATT&CK:** Initial Access → Credential Access → Lateral Movement → Impact (chained) *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **Severity:** Critical — the whole point of chaining is that individually-medium findings combine into account/enterprise takeover.
>
> **Real-world impact:** This is the page I use to tell the *story* of a cloud breach. Real compromises are rarely one bug — they're a chain that crosses boundaries most teams assess in silos: a web-app SSRF becomes cloud credentials becomes domain admin; a CI/CD token becomes a production cloud deploy. Thinking in chains is what turns a list of findings into a demonstrated path to impact.

---

## 🧭 How To Read This Page

**Fundamentals → The Canonical Chains → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Build-a-Lab → Checklist → FACT summary → References.** This page is the connective tissue; each link points to the page that covers that hop in depth.

---

## 🟢 Start Here — Fundamentals

**Why chaining matters:** defenders (and scanners) assess by silo — app team, cloud team, AD team, CI/CD team. Attackers don't. The severity of a finding is not its local CVSS; it's **what it connects to**. An SSRF is "medium" alone and "critical" when it reaches IMDS and the instance role can self-grant admin. The tester's job is to find the **edges between surfaces** and walk them.

```
   APP  ──SSRF/RCE──►  CLOUD METADATA  ──role creds──►  IAM GRAPH  ──escalate──►  ACCOUNT ADMIN
     │                                                        │
     │                                                        └──hybrid──►  ON-PREM AD
     │
   CI/CD  ──pipeline creds / OIDC──►  CLOUD DEPLOY  ──powerful role──►  ACCOUNT

   The edges (not the nodes) are the findings: each arrow is a trust boundary that wasn't enforced.
```

**The recurring boundary failures that create edges:**

```
• App trusts user input to fetch a URL        → SSRF → metadata (→ metadata page)
• Instance/function/pod runs as a broad role  → creds inherit too much (→ IAM / serverless / K8s)
• CI/CD holds broad, long-lived cloud creds    → pipeline = cloud admin (→ CICD repo)
• Cloud identity is hybrid-joined to AD        → cloud admin ↔ domain admin
• One identity can impersonate/assume another  → lateral + escalation (→ IAM pages)
```

**Glossary:**

```
Chain / kill-chain    An ordered sequence of findings crossing surfaces to reach impact.
Edge                  A trust boundary between two surfaces that an attacker can traverse.
Pivot                 Using access gained at one node to reach the next.
Blast radius          What the final node (and its identity) can reach.
Hybrid identity       Cloud identity synced/federated with on-prem AD (bridges both ways).
```

---

## 📖 The Canonical Chains (the catalogue)

```
Chain 1 — SSRF → Cloud → Account (the Capital One shape)
  Web SSRF → IMDS (→ metadata page) → instance role creds → IAM escalation (→ IAM page) →
  account admin → data (→ storage/secrets pages).

Chain 2 — SSRF/Cloud → Hybrid → On-prem AD
  Cloud admin → AD Connect / Entra Connect sync account / hybrid identity (→ Entra page) →
  on-prem Domain Admin (and the reverse: on-prem → cloud).

Chain 3 — CI/CD → Cloud
  Repo/pipeline compromise or a broad pipeline credential/OIDC trust (→ CICD-Goat repo) →
  deploy as a powerful cloud role → account.

Chain 4 — Container/K8s → Cloud
  Pod foothold → node metadata / workload identity (→ K8s + metadata pages) → cloud role →
  account.

Chain 5 — Secrets sprawl → everywhere
  A secret recovered from state/CI/env/image (→ secrets/registry pages) unlocks the next hop;
  repeat until admin.

Chain 6 — AI agent → Cloud (AI × cloud)
  Prompt injection → agent HTTP/tool → metadata/cloud API (→ AI-LLM repo + metadata page) →
  cloud creds.

Chain 7 — App → Serverless → Cloud
  Injection into a function's event → code-exec as the execution role (→ serverless page) →
  account.
```

---

## 🔍 Phase 1 — Find the Edges

```
1. Inventory the surfaces in scope: app(s), the cloud account(s), CI/CD, containers/K8s,
   identity (Entra/AD/GCP), AI agents, and how they connect.
2. For each surface, note the IDENTITY it runs as and what that identity can reach (the next node).
3. Hunt the edges:
     • App → cloud: SSRF / RCE / function injection reaching a metadata/credential endpoint.
     • Cloud → cloud: over-broad roles, impersonation/assume, setIamPolicy (→ IAM pages).
     • CI/CD → cloud: pipeline creds / OIDC trust scope (→ CICD repo).
     • Cloud ↔ on-prem: AD Connect / hybrid identity (→ Entra page).
     • Container → cloud: pod→metadata / workload identity (→ K8s page).
4. Draw the graph; identify the shortest path from an external foothold to critical impact.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Prove each HOP with the safe method from its own page (benign canary / read-only cred
  confirmation / analysis of the identity's reach), then show they CONNECT.
• Demonstrate the chain to the point of established impact, then STOP — you don't need to
  exfiltrate all data or seize the whole domain to prove the path; reaching the credential /
  the admin-capable identity is the proof.
• Grade the chain by its weakest demonstrated link: if hop 3 is only analysis (not executed),
  the chain end-to-end is STRONG SIGNAL, not VERIFIED — say exactly where you stopped and why.
```

> The power of a chain is also its danger — each hop compounds impact. Prove reachability hop-by-hop with the benign method, stop at demonstrated control, and document the stopping point and what the next hop would yield.

---

## 💥 Phase 3 — Impact & Narrative

```
The deliverable is the STORY + the graph:
  • Entry (external, unauth where possible) → each edge → final impact.
  • For each hop: the boundary that failed, the proof, and the control that breaks the chain there.
  • Business impact at the end node (data classes, blast radius, reversibility).
  • "Cheapest fix with biggest effect": usually ONE edge (fix the SSRF, scope the role, enforce
    IMDSv2, shrink the CI cred) collapses the whole chain — call that out.
```

---

## 🌍 Real-World Incidents

```
Capital One (2019) — the canonical cross-surface chain
  SSRF → IMDSv1 → instance role → S3. FACT: Verified (widely documented; drove IMDSv2 + hop-limit).

CI/CD → cloud and supply-chain → cloud intrusions
  Multiple high-profile breaches chained build-system/credential compromise into cloud/customer
  environments. FACT: Likely as a class — cite the specific advisory.

Hybrid identity bridging (cloud ↔ on-prem AD)
  Documented in major cloud/identity intrusions. FACT: Likely as a class — cite the specific report.
```

> Chains are told through specific incidents; cite the primary post-incident analysis for each. Don't invent CVEs — the lesson is the *path*, not an ID.

---

## 🧰 Tooling & Automation

```
• Per-hop tooling from each page (Burp for SSRF; CloudFox/pmapper/AzureHound/PurplePanda for the
  IAM graph; kube-* for K8s; etc.).
• Attack-path graphing — BloodHound/AzureHound (identity), pmapper/PurplePanda (cloud IAM), and
  manual diagramming to connect surfaces into one graph.
• Keep an engagement graph (even a drawn one) of nodes, identities, and edges — the chain is the
  deliverable.
```

> Version-aware: record versions. No single tool spans all surfaces — the synthesis (connecting the per-surface outputs into one path) is the tester's value, and it's manual.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain 1** (external unauth SSRF → IMDSv1 → over-broad instance role → account admin):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N / AC:L / AT:N  external, unauthenticated, straightforward against IMDSv1.
  PR:N / UI:N          no privileges or interaction.
  VC/VI/VA:H           end node = account admin → full impact.
  SC/SI/SA:H           subsequent systems = the whole account (+ on-prem via hybrid).
```

> EVIDENCE: reasoned, not official. Score the CHAIN at its demonstrated impact, but note the weakest executed link (a chain proven only to hop 2 with hop 3 by analysis is STRONG SIGNAL end-to-end). Breaking any single edge (IMDSv2, scoped role) drops the whole chain's realised severity.

---

## 🛡️ Remediation

```
1. Break the edges, not just the nodes. The highest-leverage fixes sit on the boundaries:
   • Fix SSRF + enforce IMDSv2 + block metadata egress (kills app→cloud).
   • Least-privilege every workload identity (instance/function/pod/pipeline) so a foothold
     inherits little (kills cloud→account escalation).
   • Scope/short-live CI/CD cloud creds; prefer OIDC federation with tight trust (kills CI→cloud).
   • Treat hybrid/AD-Connect as tier-0; segment cloud↔on-prem (kills cloud↔AD).
2. Defense in depth per hop — each page's controls; assume one layer fails.
3. Detect the traversal — correlate signals ACROSS surfaces (SSRF alert + unusual role use +
   metadata access) so a chain lights up even if each hop alone looks benign.
4. Prioritise by chain, not by finding. Fix the edge that collapses the most chains first.
```

---

## 📡 Detection & Logging

```
• Correlate across surfaces: app SSRF/egress alerts + instance-role creds used off-box +
  IAM escalation actions + new identities = a chain in progress.
• Alert on metadata access, role-cred use from unexpected IPs, PassRole/impersonation/
  role-assignment, and CI/CD-origin cloud API calls.
• Build detections for the EDGES (app→cloud, CI→cloud, cloud→AD), not only per-surface events.
```

---

## 🧪 Build-a-Lab

```
• Chain it end-to-end in your own account: deploy an SSRF-able app on an EC2/VM with an
  over-broad role; walk SSRF → metadata → role → IAM self-grant → "admin"; then fix ONE edge
  (IMDSv2 or role scope) and show the chain breaks.
• CloudGoat scenarios are built as chains; walk one and map the graph.
• Add a CI→cloud leg: a pipeline with a broad deploy cred; show deploy-as-powerful-role, then
  scope it.
```

Authorized accounts only; prove each hop with its benign method; stop at demonstrated control; fix-one-edge demos show defensive value.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/cross-surface-chains/`](labs/cross-surface-chains/) — clone-and-run self-contained chain (`vulnerable_chain.py` → `fixed_chain.py`), offline; complements the network-level [`labs/ssrf-metadata/`](labs/ssrf-metadata/) flagship.

> **Reuses the SSRF→metadata lab** ([`labs/ssrf-metadata/`](labs/ssrf-metadata/)) as hop 1, then reasons the chain forward. Prove each hop with its page's safe method; stop at demonstrated control.

**❌ Vulnerable (the chain)** — an app SSRF + an over-broad instance role = app → cloud → account:

```
web SSRF (/fetch?url=) ──► 169.254.169.254 (IMDS) ──► instance-role creds ──► s3:* / iam:* ──► account
# BUG at every edge: SSRF reachable, IMDSv1 allowed, role far too broad
```

**🎯 Prove it** — walk the edges, each with the benign method, stopping at control:

```bash
# hop 1 (runnable locally): the lab SSRF reads FAKE role creds from the mock IMDS:
cd labs/ssrf-metadata && python3 mock_imds.py & python3 vulnerable_app.py & ./attack.sh
# hop 2 (your sandbox): with those creds, confirm reach WITHOUT abusing it —
aws sts get-caller-identity ; aws s3 ls --impersonate... # identity + a read-only list = path shown
# EVIDENCE: grade by the WEAKEST EXECUTED link — if hop 2 is read-only-confirmed, chain = STRONG SIGNAL end-to-end.
```

**✅ Fixed** — break ONE edge and the whole chain collapses:

```
Fix the SSRF (allow-list + block link-local)  OR  enforce IMDSv2 + hop-limit 1  OR  scope the instance
role to least privilege. Any single one defeats app→cloud→account. Prioritise the edge that kills the
most chains (usually least-privilege roles + IMDSv2).
```

> The deliverable is the *graph + story*: entry → each edge → impact, with the one cheapest fix called out.

---

## ✅ Tester's Checklist

```
[ ] Inventoried in-scope surfaces and how they connect (app/cloud/CI/K8s/identity/AI)
[ ] Noted the identity each node runs as and what it can reach (next node)
[ ] Hunted the edges: app→cloud (SSRF/RCE), cloud→cloud (role/impersonation), CI→cloud,
    container→cloud, cloud↔on-prem (hybrid)
[ ] Proved each hop with its page's safe method; showed they connect
[ ] Stopped at demonstrated control; documented the stopping point + next-hop yield
[ ] Graded the chain by its weakest EXECUTED link (not best-case)
[ ] Identified the single edge whose fix collapses the most chains
[ ] Scored CVSS v4.0 at demonstrated chain impact, with the weakest-link caveat
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Verified** — Capital One (2019) SSRF→IMDS→role→S3 cross-surface chain.
- **FACT: Likely (class)** — CI/CD→cloud and hybrid-identity bridging chains; cite the specific incident report.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — grade a chain by its weakest *executed* link; proving reachability to the admin-capable identity is sufficient — don't take full impact to "prove" it. CVSS vector is reasoned per-scenario.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — chained tactics (Initial Access → Credential Access → Lateral Movement → Impact).
- Capital One (2019) analyses; CI/CD and hybrid-identity intrusion post-mortems.
- Per-hop references in: Cloud-Metadata-and-SSRF, IAM-Privilege-Escalation, Secrets-In-Cloud,
  Kubernetes-RBAC-and-Container-Escape, Azure-Entra-ID-Attacks, GCP-IAM-and-Service-Account-Abuse,
  Serverless-Abuse, and the CICD-Goat-Vapt-Writeup repo.
- CloudGoat (chained-scenario lab reference).
