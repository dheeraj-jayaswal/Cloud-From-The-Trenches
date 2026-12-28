# IAM Privilege Escalation (AWS / Azure / GCP) — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Cloud IAM Privilege Escalation · **MITRE ATT&CK:** Account Manipulation: Additional Cloud Roles (**T1098.003**), Valid Accounts: Cloud Accounts *(T1098.003 verified from a secondary source — confirm on attack.mitre.org; other IDs by name — FACT: Likely)*
>
> **CIS / CSA:** IAM least-privilege controls across the AWS/Azure/GCP benchmarks *(FACT: Likely)*
>
> **Severity:** High → Critical — IAM is the control plane; escalation here is account takeover.
>
> **Real-world impact:** Almost every serious cloud engagement comes down to the IAM graph: from some low-privilege foothold (a leaked key, an instance role via SSRF, a CI/CD cred), which permissions let me become admin? Cloud rarely has "exploits" in the memory-corruption sense — it has **misconfigured trust and over-granted permissions** that form escalation paths.

---

## 🧭 How To Read This Page

**Fundamentals → Escalation Primitives → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Provider notes → Build-a-Lab → Checklist → FACT summary → References.** Pair with [Cloud-Metadata-and-SSRF.md](Cloud-Metadata-and-SSRF.md) (a common source of the initial foothold identity).

---

## 🟢 Start Here — Fundamentals

**Cloud IAM in one paragraph:** identities (users, roles, service accounts, managed identities) are granted **permissions** via **policies**, and can often **assume** or **act as** other identities. Privilege escalation = using the permissions you have to **grant yourself more**, or to **become** a more powerful identity. It's a graph problem: nodes are identities, edges are "can modify / can assume / can pass / can create credentials for."

```
   [ low-priv identity ] ──(permission that grants more power)──► [ admin ]

   The escalation edges to hunt (provider-agnostic shapes):
     • Can modify its own / another policy      → grant itself admin
     • Can create access keys / credentials      → for a more-privileged identity
     • Can assume / impersonate a bigger role    → become it
     • Can PASS a powerful role to a compute svc  → run code as that role
     • Can create/modify compute with a role      → run as the attached role
     • Can update functions / CI-CD / deploy      → execute as a service identity
```

**Why this is THE cloud attack:** there's usually no buffer overflow to find — the "vulnerability" is an identity that can reach admin through legitimate API calls. The tester's job is to enumerate permissions and compute the reachable escalation paths, then prove one safely.

**The provider-specific escalation engines:**

```
AWS   iam:PassRole + a compute service (EC2/Lambda/ECS/Glue/CloudFormation) that runs as the
      passed role; iam:CreatePolicyVersion / AttachUserPolicy / PutUserPolicy; sts:AssumeRole
      with a permissive trust policy; iam:CreateAccessKey for another user.
Azure/Entra  Role assignments (Owner/User Access Administrator can grant any role); service
      principal credential add (addPassword) to take over an SP/app; managed identity abuse;
      Entra directory roles (Global Admin paths).
GCP   iam.serviceAccounts.actAs / getAccessToken / signJwt (impersonate a service account);
      setIamPolicy on a resource/project; deploy to a compute service running as a powerful SA.
```

**Glossary:**

```
PassRole (AWS)      Giving a compute service a role to run as — the #1 AWS escalation primitive.
AssumeRole / STS    Obtaining temporary creds for another role (if its trust policy allows you).
Service account impersonation (GCP)  actAs/getAccessToken to act as a more-privileged SA.
Role assignment (Azure)  Granting an Azure RBAC/Entra role; Owner/UAA can grant anything.
Trust policy        Who is allowed to assume a role (a misconfig here is an open door).
Confused deputy     A service acting with its identity on your behalf beyond your entitlement.
```

---

## 📖 Escalation Primitives (the catalogue, by provider)

```
AWS (classic privesc set — Rhino Security's taxonomy):
  • iam:CreatePolicyVersion / SetDefaultPolicyVersion → rewrite a policy you're attached to
  • iam:AttachUserPolicy / PutUserPolicy / AttachRolePolicy → attach AdministratorAccess
  • iam:CreateAccessKey (for another user) → become them
  • iam:PassRole + ec2:RunInstances / lambda:CreateFunction / glue / cloudformation /
    datapipeline / sagemaker → run code as a powerful role
  • sts:AssumeRole against a role with an over-permissive trust policy
  • iam:UpdateAssumeRolePolicy → make a powerful role assumable by you
  • lambda:UpdateFunctionCode on a function with a powerful role → run as it

Azure / Entra ID:
  • Owner / User Access Administrator → assign yourself/others any role
  • Service principal addPassword/addKey → hijack an app/SP with high privilege
  • Managed identity abuse → use a VM/app identity's token (→ metadata page)
  • Entra roles: paths to Privileged Role Admin / Global Admin; Conditional Access gaps

GCP:
  • iam.serviceAccounts.actAs / getAccessToken / signJwt / signBlob → impersonate a SA
  • setIamPolicy (project/resource) → grant yourself roles/owner
  • deploymentmanager / cloudfunctions / compute deploy as a powerful default SA
  • iam.serviceAccountKeys.create → long-lived key for a privileged SA
```

---

## 🔍 Phase 1 — Enumerate the IAM Graph

```
1. Establish your identity: who am I? (aws sts get-caller-identity / az ad signed-in-user /
   gcloud auth list). From a foothold (leaked key, instance role, CI token).
2. Enumerate YOUR permissions: attached/inline policies, group memberships, role trust
   policies, Azure role assignments, GCP IAM bindings.
3. Enumerate reachable identities and their power: other roles/SPs/SAs and what they can do.
4. Compute escalation paths: which of your permissions map to a known primitive above, and
   which more-powerful identity does it reach? (This is where pmapper/CloudFox/PurplePanda
   earn their keep.)
5. Note any over-permissive trust policies / role assignments / SA impersonation bindings.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Read-only path proof (preferred): use permission-mapping tooling (pmapper/CloudFox) to
  SHOW the escalation edge exists from your identity to admin → EVIDENCE: STRONG SIGNAL /
  VERIFIED-by-analysis without mutating anything. Often enough for the report.
• Minimal reversible proof (ROE sign-off): execute ONE benign step of the path — e.g. create
  a throwaway policy version / assume a role and run sts:GetCallerIdentity as it / impersonate
  a SA and read a trivial resource — then REVERT (delete the policy version / stop). Record it.
• Never grant yourself AdministratorAccess on a client account to "prove" it. Demonstrate the
  edge, take the smallest reversible step, clean up.
```

> Mutating IAM is logged and can break things. Prefer graph-analysis evidence; if you take a live step, make it the smallest reversible one under explicit ROE, and revert + document.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Leaked low-priv key → PassRole → admin (AWS)
  A found access key has iam:PassRole + lambda:CreateFunction → create a function with an
  admin role → run code as admin → account takeover.

Chain B — SSRF → instance role → escalation (→ Cloud-Metadata-and-SSRF.md)
  SSRF yields an instance role that can CreatePolicyVersion / AttachUserPolicy → self-grant admin.

Chain C — CI/CD cred → cloud (→ CICD repo)
  A pipeline's deploy credential (often broad) is used to deploy a backdoored resource running
  as a powerful role.

Chain D — GCP SA impersonation chain
  actAs/getAccessToken lets you hop SA→SA until you reach one with owner/editor → project control.

Chain E — Azure SP credential add → tenant
  Permission to add credentials to a high-priv service principal → authenticate as it →
  role-assignment rights → Global Admin path → tenant compromise.

Chain F — Cloud → on-prem/AD (hybrid)
  Cloud admin → hybrid identity / AD Connect → on-prem AD.
```

---

## 🌍 Real-World Incidents

```
IAM-misconfig escalation as the dominant cloud attack path
  Industry pentest reporting consistently puts IAM privilege escalation at the centre of AWS/
  Azure/GCP compromise; MITRE ATT&CK tracks the end-state as Additional Cloud Roles
  (T1098.003). FACT: Likely as a class; T1098.003 FACT: Likely (verify on attack.mitre.org).

AWS privesc taxonomy (Rhino Security Labs)
  The widely-cited enumeration of ~20+ AWS IAM privesc methods (PassRole, CreatePolicyVersion,
  etc.) underpins most AWS IAM testing. FACT: Likely — cite the primary write-up.
```

> IAM escalation is a misconfiguration class, not a CVE list. Cite the specific write-up/advisory; confirm any ATT&CK ID on attack.mitre.org.

---

## 🧰 Tooling & Automation

```
• pmapper (AWS) — builds the IAM graph and computes who-can-reach-admin edges.
• CloudFox — "what can this identity do / reach" enumeration across AWS (and growing).
• ScoutSuite / Prowler — multi-cloud config + IAM findings against CIS.
• enumerate-iam — brute what a set of AWS keys can call.
• GCP: PurplePanda / gcp_scanner; Azure: ROADtools / AzureHound (BloodHound for Entra) to map
  role/assignment paths.
• Policy analyzers — AWS IAM Access Analyzer, Azure PIM/least-priv reports.
```

> Version-aware: record versions; IAM primitives and provider services change (new PassRole-capable services appear). Prefer read-only graph analysis over mutating calls.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain A** (low-priv credential with a PassRole-based escalation to account admin):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N        remote (cloud control-plane APIs).
  AC:L / AT:N a known primitive, no special precondition.
  PR:L        requires some existing low-priv identity/foothold.
  UI:N        no victim interaction.
  VC/VI/VA:H  reaching admin → full account read/write/destroy.
  SC/SI/SA:H  subsequent systems = the entire account and anything it reaches (hybrid/AD).
```

> EVIDENCE: reasoned, not official. A graph edge demonstrated by analysis (not executed) is STRONG SIGNAL; an executed+reverted step is VERIFIED. Tight least-privilege + no PassRole on low-priv identities removes the edge entirely. Score the real graph.

---

## 🛡️ Remediation

```
1. Least privilege, always. No wildcards on sensitive IAM actions; scope PassRole to specific
   roles; separate duties so no single low-priv identity can self-escalate.
2. Lock down the escalation primitives:
   • AWS — restrict iam:PassRole (with iam:PassedToService conditions), CreatePolicyVersion,
     Attach*Policy, CreateAccessKey, UpdateAssumeRolePolicy; use permission boundaries + SCPs.
   • Azure — limit Owner/User Access Administrator; protect high-priv SPs from credential-add;
     use PIM (just-in-time) for privileged roles; enforce Conditional Access.
   • GCP — restrict actAs/getAccessToken; avoid default SAs with broad roles; disable SA key
     creation where possible.
3. Tighten trust policies / role assignments — who can assume/impersonate must be explicit
   and minimal.
4. Short-lived credentials — prefer roles/federation/workload identity over long-lived keys;
   rotate and inventory keys.
5. Continuous IAM analysis — run pmapper/Access Analyzer/PIM reports to catch new escalation
   edges as the account drifts.
6. Guard the footholds — fix SSRF (→ metadata page), scope instance/CI roles, so escalation
   has no low-priv starting point.
```

---

## 📡 Detection & Logging

```
• Alert on the primitive actions: PassRole to a new/powerful role, CreatePolicyVersion,
  Attach*Policy (esp. AdministratorAccess), CreateAccessKey for another user,
  UpdateAssumeRolePolicy; Azure role assignments + SP addPassword; GCP setIamPolicy /
  serviceAccountKeys.create / impersonation.
• Flag use of a role/SA from an unexpected principal or IP.
• Monitor for enumeration bursts (ListPolicies/ListRoles/GetAccountAuthorizationDetails).
• Review IAM Access Analyzer / PIM / recommender findings regularly.
```

---

## 🧩 Provider / Platform Notes

```
• AWS — PassRole is the engine; the set of PassRole-capable services grows, so re-enumerate.
  SCPs + permission boundaries are the strongest guardrails.
• Azure/Entra — the identity plane spans Azure RBAC AND Entra directory roles; map both
  (AzureHound). PIM + Conditional Access materially reduce standing privilege.
• GCP — SA impersonation chains are the signature escalation; default SAs with editor are a
  classic over-grant.
• Kubernetes — cluster RBAC is its own IAM graph; cloud IAM ↔ workload identity bridges the two.
```

---

## 🧪 Build-a-Lab

```
• CloudGoat (Rhino Security) — purpose-built AWS privesc scenarios (PassRole, policy-version,
  etc.); run pmapper/CloudFox against them.
• Build a minimal AWS account with a deliberately over-granted low-priv user; demonstrate one
  escalation path end-to-end (revert after); then apply permission boundaries/SCP and show it
  closes.
• Azure/GCP equivalents with ROADtools/PurplePanda for mapping.
```

Authorized accounts only. Prefer read-only graph analysis; any executed escalation step is the smallest reversible one under ROE, then reverted.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/iam-privilege-escalation/`](labs/iam-privilege-escalation/) — clone-and-run (`vulnerable_policy.py → fixed_policy.py`), offline, no cloud (analysis-first, no live escalation).

> **Analysis-first, no live escalation.** This one is a *policy* you reason about — the safe way to prove an escalation path is to show the permission graph allows it, not to actually seize admin. Use a sandbox account you own for any live step.

**❌ Vulnerable policy** — a "developer" role that can pass a powerful role and launch compute (classic `iam:PassRole` + `ec2:RunInstances` escalation):

```json
{ "Version": "2012-10-17", "Statement": [
  { "Effect": "Allow", "Action": ["ec2:RunInstances", "iam:PassRole"], "Resource": "*" }
]}
```

**🎯 Prove it (safely)** — show the path by *analysis*, not by escalating prod:

```bash
# Map who-can-do-what and let the tool surface escalation paths (read-only analysis):
pmapper graph create          # build the IAM graph for the account
pmapper query "preset privesc <principal>"    # => flags PassRole+RunInstances as a path to the passed role
# OR reason manually: this role can launch an instance AND pass a more-privileged role to it,
# then use that instance's credentials. EVIDENCE: STRONG SIGNAL (path shown); VERIFIED only if you
# demonstrate it end-to-end in a SANDBOX you own.
```

**✅ Fixed policy** — remove the escalation primitive; constrain `PassRole` to a specific, least-privileged role via a condition:

```json
{ "Version": "2012-10-17", "Statement": [
  { "Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "*" },
  { "Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::123456789012:role/app-minimal",
    "Condition": { "StringEquals": { "iam:PassedToService": "ec2.amazonaws.com" } } }
]}
```

> The escalation isn't the `*` on one action — it's the **combination** (`PassRole` + a launch action) that lets a low-priv principal borrow a high-priv role. Scope `PassRole` and the path closes.

---

## ✅ Tester's Checklist

```
[ ] Established the foothold identity (whoami) and how it was obtained
[ ] Enumerated YOUR permissions (policies/assignments/bindings/trust)
[ ] Enumerated reachable identities and their privilege
[ ] Computed escalation paths with graph tooling (pmapper/CloudFox/AzureHound/PurplePanda)
[ ] Matched findings to known primitives (PassRole / policy-version / impersonation / role-assign)
[ ] Proved the edge by analysis; any live step minimal, reversible, ROE-approved, reverted
[ ] Checked trust policies / role assignments / SA impersonation for over-permissiveness
[ ] Linked to the foothold source (SSRF/instance role/CI cred) for the full chain
[ ] Graded EVIDENCE (analysis vs executed); scored CVSS v4.0 on the real graph
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely** — IAM privilege escalation as the dominant cloud attack path; MITRE ATT&CK Additional Cloud Roles **T1098.003** (verify on attack.mitre.org).
- **FACT: Likely** — the AWS privesc primitive taxonomy (PassRole, CreatePolicyVersion, …); cite the primary write-up (Rhino Security Labs).
- **FACT: Verify per engagement** — provider IAM behaviours and the set of PassRole-capable services change; re-enumerate.
- **EVIDENCE note** — a graph edge shown by analysis is STRONG SIGNAL; an executed+reverted step is VERIFIED. CVSS vector is a reasoned per-scenario assessment.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Account Manipulation: Additional Cloud Roles (T1098.003); Valid Accounts: Cloud Accounts.
- Rhino Security Labs — AWS IAM privilege-escalation methods.
- AWS IAM / PassRole docs; Azure RBAC & Entra roles / PIM; GCP IAM & service-account impersonation docs.
- CIS Benchmarks (AWS/Azure/GCP) IAM sections; CSA CCM.
- CloudGoat (lab reference).
