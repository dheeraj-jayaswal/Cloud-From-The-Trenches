# GCP IAM & Service-Account Abuse — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Google Cloud IAM & service-account (SA) abuse · **MITRE ATT&CK:** Valid Accounts: Cloud Accounts; Account Manipulation *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **CIS / Provider:** CIS Google Cloud Benchmark; Google Cloud security docs *(FACT: Verify current defaults/versions)*
>
> **Severity:** High → Critical — in GCP, service accounts *are* the attack surface; impersonation chains reach project/org owner.
>
> **Real-world impact:** GCP compromise is overwhelmingly about **service accounts** and the **impersonation** permissions that let one identity act as another. The signature escalation is an SA-impersonation chain (`actAs`/`getAccessToken`/`signJwt`) hopping identity to identity until you reach Owner/Editor — plus the classic over-privileged **default** service accounts.

---

## 🧭 How To Read This Page

**Fundamentals → The Escalation Engines → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Platform notes → Build-a-Lab → Checklist → FACT summary → References.** Pairs with [IAM-Privilege-Escalation.md](IAM-Privilege-Escalation.md) (cross-cloud view) and [Cloud-Metadata-and-SSRF.md](Cloud-Metadata-and-SSRF.md) (GCP metadata tokens).

---

## 🟢 Start Here — Fundamentals

**GCP IAM in one paragraph:** permissions are grouped into **roles**, bound to **members** (users, groups, service accounts) on a **resource** (org → folder → project → resource) via an **IAM policy**, and bindings **inherit down** the hierarchy. The dominant identity type for workloads is the **service account (SA)** — and the dangerous twist is that identities can be granted permission to **impersonate** (act as) an SA, which is how privilege escalates.

```
   Org ─► Folder ─► Project ─► Resource     (IAM bindings inherit DOWNWARD)
                        │
                 [ Service Accounts ]  ← workloads run AS these
                        ▲
        impersonation:  iam.serviceAccounts.actAs / getAccessToken / signJwt / signBlob
        key creation:   iam.serviceAccountKeys.create  → long-lived SA key
        policy set:     *.setIamPolicy  → grant yourself/others roles
```

**Why SAs dominate:** almost everything in GCP runs as an SA (Compute, GKE, Cloud Run, Functions, Cloud Build). Compromise or impersonate the right SA and you inherit its (often broad) roles. The classic over-grant is the **default Compute/App Engine SA with Editor** on the whole project — if a workload runs as it, a foothold on that workload is near-project-owner.

**The escalation engines (what to hunt):**

```
• iam.serviceAccounts.actAs            → run resources (VM/Function/Run/Build) AS a powerful SA.
• iam.serviceAccounts.getAccessToken   → mint a token for an SA you can impersonate.
• iam.serviceAccounts.signJwt / signBlob → forge assertions to authenticate as the SA.
• iam.serviceAccountKeys.create        → long-lived key for a privileged SA (persistence).
• resourcemanager/*.setIamPolicy       → grant yourself a role (self-escalate) at project/resource.
• deploy to a compute service as a default/powerful SA (Cloud Build is a frequent culprit).
• actAs chains                         → hop SA→SA until you reach Owner/Editor.
```

**Glossary:**

```
Service account (SA)   Non-human identity workloads run as; impersonation is the escalation vector.
Impersonation          actAs/getAccessToken/signJwt to act as an SA without its key.
Default SA             Auto-created Compute/App Engine SA, historically granted Editor project-wide.
Primitive roles        Owner/Editor/Viewer — broad legacy roles (Editor ≈ write-everything).
setIamPolicy           Permission to change who has which roles on a resource/project.
Workload Identity      GKE/Cloud Run binding KSA↔GSA (→ Kubernetes page).
Org policy / VPC-SC     Guardrails (constraints) and data-exfiltration boundaries.
```

---

## 📖 Attack Surfaces (the catalogue)

```
• Default-SA-with-Editor workloads → foothold on the workload ≈ project write (very common).
• actAs/getAccessToken on a powerful SA → impersonate → inherit its roles.
• actAs chains → SA→SA→…→Owner/Editor.
• serviceAccountKeys.create on a privileged SA → long-lived key (persistence + reuse).
• setIamPolicy at project/folder/org → self-grant Owner.
• Cloud Build / Deployment Manager running as a powerful SA → deploy code as it.
• Metadata token on GCE/GKE/Cloud Run (→ metadata page) → the resource's SA token.
• Over-broad primitive roles (Editor/Owner) granted to users/groups/SAs.
• Public IAM bindings (allUsers/allAuthenticatedUsers) on resources/buckets (→ storage page).
• OAuth scopes on instances limiting/expanding what the SA token can do.
```

---

## 🔍 Phase 1 — Enumerate the IAM Graph

```
1. Who am I? (gcloud auth list / token). User or SA? From what foothold?
2. My permissions: project/folder/org IAM bindings; roles on resources; what I can do
   (gcloud projects get-iam-policy; test with policy analyzer).
3. Service accounts: list SAs and their roles; which can I impersonate (actAs/getAccessToken)?
   which have keys I can create?
4. Workloads & their SAs: Compute/GKE/Cloud Run/Functions/Cloud Build — which run as default/
   powerful SAs I can reach?
5. Escalation paths: match my permissions to the engines above; map actAs chains to Owner/Editor.
6. Guardrails: org policies/constraints, VPC-SC perimeters, OAuth scopes on instances.
7. Map with tooling (PurplePanda / gcp_scanner) — paths from me → Owner.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Path by analysis (preferred): show (via policy + tooling) that your identity can actAs /
  getAccessToken a powerful SA, or setIamPolicy to self-grant → EVIDENCE: STRONG SIGNAL /
  VERIFIED-by-analysis. Often enough; no mutation.
• Minimal reversible step (ROE): impersonate an SA and run a benign read (e.g. list a
  resource you're allowed to) to prove the token works → VERIFIED; don't wield further.
• Metadata token: on a GCE/Cloud Run resource you own, fetch the SA token (benign API read)
  → VERIFIED bridge (→ metadata page).
• Never self-grant Owner on a client project to "prove" it — demonstrate the edge, take the
  smallest reversible read, clean up (delete any key you created).
```

> GCP actions are logged in Cloud Audit Logs. Prefer analysis evidence; any live step is a benign read as the impersonated SA, reversible, ROE-gated; delete any SA key created for a test.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Foothold on default-SA workload → project write
  Compromise a GCE/Cloud Run/Function running as the default Editor SA → write across the
  project (create resources, read data, escalate).

Chain B — actAs impersonation chain → Owner
  Your identity can actAs SA-1 → SA-1 can actAs SA-2 → … → an SA with Owner → project control.

Chain C — serviceAccountKeys.create → persistent powerful key
  Create a long-lived key for a privileged SA → durable access (survives your session).

Chain D — setIamPolicy → self-grant Owner
  Permission to set the project IAM policy → add yourself as Owner.

Chain E — SSRF/metadata → SA token (→ metadata page)
  Reach metadata.google.internal with Metadata-Flavor header → the resource's SA token.

Chain F — Cloud Build as powerful SA (→ CICD repo)
  Trigger a build that runs as a broad SA → execute code as it.

Chain G — Public IAM binding (allUsers) → data/control (→ storage page)
  allUsers/allAuthenticatedUsers on a bucket/resource → anonymous access.
```

---

## 🌍 Real-World Incidents

```
Default-SA-with-Editor over-grant (recurring class)
  The auto-created Compute/App Engine SA historically holds Editor project-wide; workloads
  running as it make footholds near-project-owner. FACT: Likely as a class — cite the
  specific write-up; Google has moved to reduce default grants over time (verify current behaviour).

SA impersonation / key-creation escalation research
  Well-documented GCP privesc via actAs/getAccessToken/signJwt and serviceAccountKeys.create.
  FACT: Likely as a class — cite the primary research (e.g. Rhino Security's GCP privesc work).
```

> GCP escalation is a config class, not a CVE list. Cite the specific research; confirm any ATT&CK ID on attack.mitre.org; verify current default-SA behaviour (it has tightened over time).

---

## 🧰 Tooling & Automation

```
• PurplePanda — maps GCP (and multi-cloud) IAM relationships and escalation paths.
• gcp_scanner (Google) — enumerate what a set of GCP creds/tokens can access.
• GCPwn / community GCP privesc toolkits — enumerate + (lab) escalation primitives.
• ScoutSuite / Prowler (GCP) — config + IAM findings vs CIS.
• gcloud + policy analyzer (read-only) — get-iam-policy, test-iam-permissions, recommender.
```

> Version-aware: record versions. Default-SA and impersonation behaviours change; re-enumerate. Prefer read-only enumeration + path analysis; run escalation primitives in a lab/ROE and delete any created keys.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain B** (low-priv identity with an actAs impersonation chain to an Owner SA):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N        remote (GCP APIs).
  AC:L / AT:N a known primitive; no special precondition.
  PR:L        requires a low-priv identity/foothold.
  UI:N        no victim interaction.
  VC/VI/VA:H  reaching Owner/Editor → full project read/write/destroy.
  SC/SI/SA:H  subsequent systems = the project/org and anything its SAs reach.
```

> EVIDENCE: reasoned, not official. A path shown by PurplePanda (not executed) is STRONG SIGNAL; an executed+reverted read as the SA is VERIFIED. Removing Editor from default SAs, disabling SA key creation, and least-privilege impersonation remove the chain. Score the real graph.

---

## 🛡️ Remediation

```
1. Kill default-SA over-grant. Don't run workloads as the default Editor SA; create dedicated
   least-privilege SAs per workload; remove/avoid primitive roles (Owner/Editor) — use
   predefined/custom least-priv roles.
2. Lock down impersonation. Grant iam.serviceAccounts.actAs/getAccessToken/signJwt narrowly,
   per-SA, to only the identities that need it; audit impersonation bindings.
3. Disable SA key creation where possible. Prefer short-lived impersonation/Workload Identity
   over long-lived keys; use the org policy constraint to disable key creation; rotate/inventory
   any keys.
4. Restrict setIamPolicy. Few identities should edit IAM at project/folder/org; separate duties.
5. Guardrails. Org Policy constraints (e.g. disable key creation, restrict public bindings),
   VPC Service Controls to bound data exfiltration.
6. Metadata + OAuth scopes. Protect GCE/Cloud Run metadata (→ metadata page); set restrictive
   instance OAuth scopes.
7. Workload Identity for GKE (→ Kubernetes page); least-privilege GSA binding.
8. Monitor with the detections below (Cloud Audit Logs).
```

---

## 📡 Detection & Logging

```
• Alert on SA impersonation (GenerateAccessToken/SignJwt), serviceAccountKeys.create, and
  setIamPolicy changes (esp. granting Owner/Editor or public members).
• Flag new role bindings adding primitive roles or allUsers/allAuthenticatedUsers.
• Monitor metadata-token use and SA activity from unexpected contexts/IPs.
• Watch Cloud Build / Deployment Manager runs as powerful SAs.
• Org Policy / recommender drift alerts for over-privilege.
```

---

## 🧩 Platform Notes

```
• Default SAs — historically Editor project-wide; Google has tightened defaults over time —
  verify the project's ACTUAL bindings, don't assume.
• Impersonation — the signature GCP escalation; actAs is the key permission to scope.
• GKE — Workload Identity binds KSA↔GSA; check scope (→ Kubernetes page).
• Cloud Run / Functions / Cloud Build — each runs as an SA; check which and how broad.
• VPC-SC + Org Policy — the strongest guardrails against exfiltration and risky bindings.
```

---

## 🧪 Build-a-Lab

```
• In a test project: give a user actAs on an Editor/Owner SA; impersonate it and run a benign
  read; then scope impersonation per-SA and show it's blocked.
• Deploy a Cloud Function as the default Editor SA; show the foothold's reach; then switch to a
  least-priv dedicated SA.
• Map with PurplePanda; show a path to Owner; apply org-policy key-creation disable + remove
  primitive roles; re-map.
```

Authorized projects only; prefer path analysis; any live step is a benign read as the SA, reversible, ROE-gated; delete created keys.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/gcp-iam-sa-abuse/`](labs/gcp-iam-sa-abuse/) — clone-and-run (`vulnerable_bindings.py → fixed_bindings.py`), offline, no cloud (analysis-first, no impersonation).

> **Your own GCP sandbox project.** Prove the impersonation/escalation path; `--impersonate-service-account` shows capability cleanly.

**❌ Vulnerable** — a low-priv principal granted `iam.serviceAccountTokenCreator` on a high-priv SA (classic GCP privesc):

```
user:dev@lab → roles/iam.serviceAccountTokenCreator on sa: admin-sa@proj.iam.gserviceaccount.com
# BUG: dev can mint tokens AS admin-sa, inheriting its (much larger) permissions
```

**🎯 Prove it** — impersonate the privileged SA and act with its rights (in your own project):

```bash
gcloud projects get-iam-policy proj --format=json | jq '.bindings[] | select(.role|test("TokenCreator"))'
gcloud storage ls --impersonate-service-account=admin-sa@proj.iam.gserviceaccount.com gs://lab-canary/
# the call succeeds AS admin-sa. EVIDENCE: VERIFIED escalation path (your sandbox).
# (related edges: actAs + deploy, setIamPolicy, SA key creation — enumerate with CloudFox/PurplePanda.)
```

**✅ Fixed** — remove the escalation grant; least-privilege; no long-lived SA keys:

```bash
gcloud iam service-accounts remove-iam-policy-binding admin-sa@proj.iam.gserviceaccount.com \
  --member="user:dev@lab" --role="roles/iam.serviceAccountTokenCreator"
# grant only the minimal role on the minimal resource; prefer workload identity over SA keys;
# alert on SA key creation + TokenCreator grants (see the Logging page).
```

> GCP privesc is an impersonation-graph problem (TokenCreator / actAs / setIamPolicy). Prove the path by impersonating in your own project; confirm the grant server-side.

---

## ✅ Tester's Checklist

```
[ ] Established principal (user/SA) and foothold origin
[ ] Enumerated my IAM bindings (project/folder/org) and effective permissions
[ ] Listed SAs + roles; identified which I can actAs/getAccessToken/signJwt
[ ] Checked serviceAccountKeys.create and setIamPolicy rights (escalation/persistence)
[ ] Found workloads running as default/powerful SAs I can reach
[ ] Checked metadata-token reachability (→ metadata page) and instance OAuth scopes
[ ] Checked guardrails (org policy constraints, VPC-SC) and public IAM bindings
[ ] Mapped actAs chains to Owner/Editor (PurplePanda/gcp_scanner)
[ ] Proved edges by analysis; any live step benign/reversible/ROE; deleted created keys
[ ] Graded EVIDENCE; scored CVSS v4.0 on the real graph
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — default-SA-with-Editor over-grant and SA-impersonation/key-creation escalation as the dominant GCP paths; cite the specific research.
- **FACT: Verify per project** — default-SA behaviour has tightened over time; confirm the project's actual bindings/roles.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — PurplePanda path = STRONG SIGNAL; executed+reverted read = VERIFIED. CVSS vector is reasoned per-scenario.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Valid Accounts: Cloud Accounts; Account Manipulation (map IDs).
- Google Cloud IAM / service-account impersonation / org-policy docs; CIS Google Cloud Benchmark.
- Rhino Security Labs — GCP privilege-escalation research.
- PurplePanda / gcp_scanner / GCPwn documentation.
