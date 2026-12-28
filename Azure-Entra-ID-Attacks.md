# Azure & Entra ID (Azure AD) Attacks — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Microsoft Entra ID (Azure AD) + Azure RBAC attacks · **MITRE ATT&CK:** Valid Accounts: Cloud Accounts; Account Manipulation; Steal Application Access Token *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **CIS / Provider:** CIS Microsoft Azure / Entra Benchmarks; Microsoft security docs *(FACT: Verify current defaults/versions)*
>
> **Severity:** High → Critical — Entra is the identity plane for Azure *and* Microsoft 365; Global Admin is tenant-wide.
>
> **Real-world impact:** Azure has two intertwined authorization systems — **Entra ID** (the directory: users, groups, apps/service principals, directory roles like Global Admin) and **Azure RBAC** (control over subscriptions/resources: Owner, Contributor, User Access Administrator). Most Azure escalation is moving between them: a resource foothold → managed identity → Entra role → tenant. I map both graphs and the bridges between them.

---

## 🧭 How To Read This Page

**Fundamentals → The Two Planes → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Platform notes → Build-a-Lab → Checklist → FACT summary → References.** Pairs with [IAM-Privilege-Escalation.md](IAM-Privilege-Escalation.md) (the cross-cloud view) and [Cloud-Metadata-and-SSRF.md](Cloud-Metadata-and-SSRF.md) (managed-identity tokens).

---

## 🟢 Start Here — Fundamentals

**Two planes, and the bridges between them:**

```
   ENTRA ID (directory / identity plane)          AZURE RBAC (resource plane)
   ─────────────────────────────────────          ───────────────────────────
   Users, Groups, Devices                          Management groups
   Applications + Service Principals (SPs)          Subscriptions
   Managed Identities                               Resource groups / Resources
   Directory roles: Global Admin, Privileged        Roles: Owner, Contributor,
     Role Admin, Application Admin, etc.              User Access Administrator (UAA)

            ▲                     bridges                      ▲
            └──── Managed identity on a VM/app ───────────────┘  (resource → token → Entra/Azure)
            └──── SP credential add / app consent ────────────┘  (own an app → its privileges)
            └──── UAA / Owner can grant Entra-adjacent access ─┘
```

**Why this matters:** owning a **resource** (a VM via SSRF, a web app) often yields a **managed identity token**, which has Azure RBAC and/or Graph permissions — a path *into* the directory. Conversely, an **Entra** foothold (a user, an app) can be escalated via directory roles to **Global Admin**, which controls the whole tenant (Azure + M365). The signature Azure attack is crossing from resource → identity → tenant.

**The escalation engines (what to hunt):**

```
• User Access Administrator / Owner  → can grant any Azure role (incl. to themselves).
• Service principal credential add (addPassword/addKey)  → authenticate AS a high-priv app/SP.
• Application Administrator / Cloud App Admin  → add creds to apps → SP takeover.
• Privileged Role Administrator  → assign Entra directory roles (→ Global Admin).
• Managed identity abuse  → use a VM/app identity's token for Azure/Graph.
• Dynamic group / role-assignable group manipulation  → indirect role gain.
• Consent/OAuth app abuse (illicit consent)  → app granted broad Graph scopes.
• Conditional Access / MFA gaps  → legacy auth, device-code phishing, token theft.
```

**Glossary:**

```
Entra ID            Microsoft's cloud directory (formerly Azure AD).
Service principal (SP)  An app's identity in a tenant; owning its creds = acting as the app.
Managed identity    An Azure-managed SP attached to a resource (VM/app) — token via metadata.
Directory role      Entra role (Global Admin, Privileged Role Admin, App Admin, …).
Azure RBAC role     Resource-plane role (Owner, Contributor, UAA).
PIM                 Privileged Identity Management — just-in-time elevation for roles.
Illicit consent     Tricking a user/admin into consenting an app to broad Graph permissions.
```

---

## 📖 Attack Surfaces (the catalogue)

```
Entra directory:
  • SP credential add (addPassword) on a privileged app → act as it.
  • App Admin / Cloud App Admin → add creds to any app → SP takeover.
  • Privileged Role Admin → grant Global Admin.
  • Role-assignable / dynamic groups → indirect privileged role.
  • Illicit OAuth consent → app with broad Graph scopes (read mail/files, etc.).
  • Guest/B2B over-permission; stale/over-privileged users.

Azure RBAC:
  • Owner / User Access Administrator → assign roles (self-escalate).
  • Managed identity with Contributor/Owner → control resources (and run code as it).
  • Automation Accounts / Runbooks / Function apps running as powerful identities.
  • Key Vault access policy/RBAC over-grant (→ Secrets page).

Bridges / auth:
  • Managed identity token via IMDS (→ metadata page) → Graph/ARM.
  • Device-code / legacy-auth phishing; token theft/replay; missing/again-weak Conditional Access.
  • AD Connect / hybrid identity → on-prem AD (and vice-versa).
```

---

## 🔍 Phase 1 — Enumerate Both Planes

```
1. Who am I? (az ad signed-in-user / token claims). User, SP, or managed identity?
2. Entra: my directory roles, group memberships, owned apps/SPs, and app consents.
3. Azure RBAC: my role assignments across management groups/subscriptions/resource groups.
4. Reachable high-value: privileged SPs/apps I can add creds to; roles I can assign; managed
   identities I can use; Key Vaults I can read (→ Secrets).
5. Bridges: any managed-identity token obtainable (→ metadata)? AD Connect / hybrid present?
6. Auth posture: Conditional Access, MFA coverage, legacy auth enabled, device-code exposure.
7. Map with BloodHound/AzureHound: paths from me → Global Admin / Owner.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Path by analysis (preferred): AzureHound/BloodHound showing an edge from your principal to
  Global Admin / Owner → EVIDENCE: STRONG SIGNAL / VERIFIED-by-analysis, no mutation.
• Minimal reversible step (ROE): e.g. add a credential to a test SP you're permitted to, or
  self-assign a benign role on a throwaway RG, confirm, then REMOVE it. Record it.
• Managed identity: obtain a token (benign Graph/ARM read like whoami) from a resource you own
  → VERIFIED bridge (→ metadata page). Don't wield it further.
• Never grant yourself Global Admin / Owner on a client tenant to "prove" it — demonstrate the
  edge and take the smallest reversible action.
```

> Entra/Azure changes are tenant-wide and logged. Prefer AzureHound path evidence; any live step is minimal, reversible, ROE-gated, and reverted; treat recovered tokens/creds as live.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — SSRF/VM → managed identity → Azure RBAC → resources (→ metadata page)
  Managed-identity token with Contributor/Owner → control the subscription's resources.

Chain B — App Admin → SP credential add → privileged app → tenant
  Add a secret to a high-priv SP → authenticate as it → its Graph/role rights → escalate.

Chain C — User Access Administrator / Owner → self-assign roles → subscription takeover.

Chain D — Illicit consent → Graph data (M365)
  Phish an admin/user into consenting an app with broad Graph scopes → read mail/files/Teams.

Chain E — Privileged Role Admin → Global Admin → tenant (Azure + M365)
  Assign yourself/another a Global-Admin-adjacent role → total tenant control.

Chain F — Hybrid → on-prem AD (and reverse)
  AD Connect / Entra Connect sync account abuse bridges cloud ↔ on-prem AD.
```

---

## 🌍 Real-World Incidents

```
Service-principal / app-consent abuse & managed-identity escalation
  Widely documented as central Azure attack paths; nation-state and commodity actors have
  abused SP credentials, illicit consent, and token theft. FACT: Likely as a class — cite the
  specific advisory/report.

Hybrid identity (AD Connect) bridging
  Cloud↔on-prem compromise via sync accounts is a well-known escalation. FACT: Likely as a
  class — cite the specific write-up.
```

> Entra attacks are a config/identity class, not a CVE list. Cite specific advisories; confirm any ATT&CK ID on attack.mitre.org.

---

## 🧰 Tooling & Automation

```
• AzureHound + BloodHound — map Entra/Azure attack paths to Global Admin / Owner.
• ROADtools (roadrecon) — enumerate Entra tenant objects/roles/apps/consents.
• MicroBurst / PowerZure — Azure enumeration + (lab) escalation primitives.
• ScoutSuite / Prowler (Azure) — config + RBAC findings vs CIS.
• az CLI / Microsoft Graph (read-only) — signed-in-user, role assignments, SP list, consents.
```

> Version-aware: record versions. Entra/Graph behaviours and defaults change; re-enumerate. Prefer read-only enumeration + path analysis; run escalation primitives only in a lab/ROE.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain B** (App Administrator → add credential to a high-priv SP → tenant-level privilege):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N        remote (Entra/Graph APIs).
  AC:L / AT:N a known primitive; no special precondition.
  PR:L        requires an App-Admin-ish foothold.
  UI:N        no victim interaction (illicit-consent variants would be UI:A).
  VC/VI/VA:H  acting as a tenant-privileged SP → full read/write/destroy.
  SC/SI/SA:H  subsequent systems = the whole tenant (Azure + M365) and hybrid AD.
```

> EVIDENCE: reasoned, not official. A path shown by AzureHound (not executed) is STRONG SIGNAL; executed+reverted is VERIFIED. PIM (JIT), least standing privilege, Conditional Access, and app-consent governance lower this materially. Score the real posture.

---

## 🛡️ Remediation

```
1. Minimise standing privilege. Few permanent Global Admins; use PIM (just-in-time) for all
   privileged Entra + Azure roles; require approval + MFA for activation.
2. Protect privileged SPs/apps. Restrict who can add credentials (App Admin / Cloud App Admin);
   monitor addPassword/addKey; review app consents; disable user consent to risky permissions.
3. Lock Azure RBAC. Limit Owner / User Access Administrator; scope Contributor; no standing
   Owner for day-to-day identities.
4. Harden auth. Enforce MFA + phishing-resistant methods; Conditional Access; disable legacy
   auth; restrict device-code flow; protect against token theft/replay.
5. Managed identities least-privilege. Scope their RBAC/Graph rights; enforce IMDS protections
   on VMs (→ metadata page).
6. Govern guests/B2B; review stale/over-privileged users and role-assignable groups.
7. Secure hybrid (AD Connect) — treat the sync account as tier-0; monitor it.
8. Monitor with the detections below; use Microsoft Entra ID Protection / Defender signals.
```

---

## 📡 Detection & Logging

```
• Alert on SP credential adds (addPassword/addKey), new app consents (esp. broad Graph scopes),
  and new privileged directory-role assignments (Global/Privileged Role/App Admin).
• Alert on Azure role assignments (Owner/UAA) and managed-identity token use from odd contexts.
• Flag legacy-auth sign-ins, device-code flows, impossible-travel, and token replay.
• Monitor AD Connect / sync-account activity.
• Review Entra audit + sign-in logs; use ID Protection risk detections.
```

---

## 🧩 Platform Notes

```
• Entra vs Azure RBAC — two planes; map BOTH (AzureHound covers both + the bridges).
• Managed identities — the primary resource→identity bridge; scope tightly; protect IMDS.
• M365 blast radius — Global Admin owns Exchange/SharePoint/Teams too; Entra compromise ≠
  "just Azure".
• Hybrid — AD Connect is tier-0; cloud and on-prem compromise bridge both ways.
• PIM/Conditional Access — the strongest standing-privilege and auth controls; verify coverage.
```

---

## 🧪 Build-a-Lab

```
• In a test tenant: grant a user App Administrator; demonstrate adding a credential to a
  privileged SP and authenticating as it (remove the credential after); then restrict and show
  it's blocked.
• Map the tenant with AzureHound/ROADtools; show a path to Global Admin; then apply PIM +
  least standing privilege and re-map.
• Microsoft's own test-tenant guidance / community Azure attack-range labs.
```

Authorized tenants only; prefer path analysis; any live credential/role step is minimal, reversible, ROE-gated, reverted.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/azure-entra-id/`](labs/azure-entra-id/) — clone-and-run (`vulnerable_entra.py → fixed_entra.py`), offline, no cloud (analysis-first, no tenant).

> **Your own Entra tenant.** Analysis-first — show the escalation path via enumeration; demonstrate end-to-end only in a tenant you own.

**❌ Vulnerable** — an app registration / service principal with an over-broad app role + a long-lived client secret:

```
App 'lab-app' granted Microsoft Graph application permission: Directory.ReadWrite.All (admin-consented)
Client secret valid 24 months, stored in config.   # BUG: a leaked secret = directory write as the app
```

**🎯 Prove it (safely)** — enumerate the path; confirm capability without abusing it:

```bash
# map SPs, app roles, owners, and escalation edges (read-only enumeration):
AzureHound / roadrecon gather        # then inspect in BloodHound: who can add creds to a privileged SP?
az ad sp show --id <appId> --query "appRoles"      # shows the over-broad grant
# capability is shown by the graph (add-secret-to-privileged-SP / consent abuse). EVIDENCE: STRONG SIGNAL;
# VERIFIED only if you exercise it in YOUR tenant. Don't touch a client's live directory.
```

**✅ Fixed** — least-privilege Graph perms, short-lived creds, consent governance:

```
Replace Directory.ReadWrite.All with the minimal scoped permission the app truly needs.
Prefer workload-identity federation over client secrets; if secrets, short TTL + rotation + Key Vault.
Lock down admin-consent workflow; alert on addPassword/addKey to privileged SPs (see the Logging page).
```

> The dangerous edge is usually "who can add credentials to a privileged SP / consent an app" — surface it with the graph, confirm server-side.

---

## ✅ Tester's Checklist

```
[ ] Established principal type (user / SP / managed identity) and its claims
[ ] Enumerated Entra directory roles, groups, owned apps/SPs, and app consents
[ ] Enumerated Azure RBAC assignments (mgmt group / subscription / RG / resource)
[ ] Found reachable high-value: privileged SPs to cred-add, roles to assign, MIs to use
[ ] Checked bridges: managed-identity token (→ metadata), AD Connect/hybrid
[ ] Checked auth posture: MFA/Conditional Access/legacy auth/device-code
[ ] Mapped paths to Global Admin / Owner with AzureHound/BloodHound
[ ] Proved edges by analysis; any live step minimal, reversible, ROE, reverted
[ ] Graded EVIDENCE (path vs executed); scored CVSS v4.0 on the real posture
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — SP credential-add, illicit consent, managed-identity escalation, UAA/Owner self-assignment, hybrid bridging as central Azure attack paths; cite the specific advisory.
- **FACT: Verify per tenant** — Entra/Graph behaviours, consent and Conditional Access defaults change; re-enumerate.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — AzureHound path = STRONG SIGNAL; executed+reverted = VERIFIED. CVSS vector is reasoned per-scenario.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Valid Accounts: Cloud Accounts; Account Manipulation; Steal Application Access Token (map IDs).
- Microsoft Entra ID security docs; PIM; Conditional Access; app-consent governance.
- AzureHound / BloodHound; ROADtools; MicroBurst / PowerZure documentation.
- CIS Microsoft Azure Foundations Benchmark; CSA CCM.
