# Logging, Detection Evasion & Persistence — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Cloud audit-logging gaps, detection evasion & persistence · **MITRE ATT&CK:** Impair Defenses: Disable Cloud Logs; Create Account: Cloud Account; Account Manipulation; Event Triggered Execution *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **CIS / Provider:** CloudTrail/Config, Microsoft Defender for Cloud/Sentinel, GCP Cloud Audit Logs/SCC *(FACT: Verify current defaults)*
>
> **Severity:** Medium → High — not a breach by itself, but it decides whether a breach is *seen* and whether the attacker *stays*.
>
> **Real-world impact:** This page is the defender's-eye view of an engagement: can the blue team actually see what I did, and can I quietly keep access? I assess **logging coverage** (are the right trails on, central, and tamper-resistant?), **evasion** (can an attacker blind or avoid logging?), and **persistence** (the quiet footholds that survive credential rotation). Weak logging turns a contained finding into an undetectable one.

---

## 🧭 How To Read This Page

**Fundamentals → Three Problems → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Platform notes → Build-a-Lab → Checklist → FACT summary → References.** This is the connective tissue for the whole repo — every other page's chain is louder or quieter depending on what's here.

---

## 🟢 Start Here — Fundamentals

**The three questions this page answers:**

```
1. COVERAGE    Are the control-plane (and data-plane) audit logs ON, in every region/account/
               project, centralised, and retained? Gaps = blind spots an attacker lives in.
2. EVASION     Can an attacker DISABLE/DELETE/avoid logging (stop a trail, delete a sink,
               use an unlogged path, operate in an unmonitored region/account)?
3. PERSISTENCE Can an attacker plant a QUIET foothold that survives detection + credential
               rotation (a backdoor identity, trust, key, trigger, or forwarding rule)?
```

**Why logging is a first-class target:** cloud attacks are API calls, and the audit trail (CloudTrail / Azure Activity + sign-in / GCP Cloud Audit Logs) is often the *only* evidence. Attackers who can stop a trail, delete the sink, or work where logging isn't enabled operate invisibly. Defenders who centralise logs to a separate, tamper-resistant account and alert on "logging changed" remove that option.

**Why persistence differs in cloud:** you rarely drop a binary on a box — you plant **identity and trust**: a new IAM user/role with keys, an added trust/federation, an SP credential, an SA key, an event-triggered function, a mail-forwarding/OAuth-consent rule. These survive rotating the *compromised* credential, which is why rotation alone isn't eviction.

**Glossary:**

```
CloudTrail / Activity Log / Cloud Audit Logs   The control-plane audit trail per provider.
Management vs data events   API control-plane actions vs object-level (e.g. S3 GetObject) events.
Central logging account     A separate, locked account/project aggregating logs (tamper-resistance).
Evasion                     Disabling/deleting logging, or using unlogged/unmonitored paths.
Persistence                 A durable foothold surviving rotation (identity/trust/key/trigger).
Dwell time                  How long an attacker remains undetected.
```

---

## 📖 Three Problems (the catalogue)

```
COVERAGE GAPS
  • CloudTrail not multi-region / not in all accounts; no org trail.
  • Data events off (S3/object reads unlogged) — exfil invisible.
  • Logs not centralised; short/again-mutable retention; no alerting.
  • Unmonitored regions/accounts/projects (shadow or legacy).

EVASION
  • StopLogging / DeleteTrail / delete log sink/bucket (AWS); diagnostic-setting delete (Azure);
    disable/exclude Cloud Audit Logs (GCP).
  • Modify/exclude log filters; operate in a region with logging off.
  • Use an identity/path that isn't alerted on; exploit log-delivery delay.

PERSISTENCE
  • New IAM user/role + access keys; added role trust / cross-account trust; external IdP
    federation.
  • SP credential add (Azure); SA key create (GCP); backdoor directory/project role.
  • Event-triggered function / Lambda / EventBridge / Cloud Scheduler as a dormant implant.
  • Mail-forwarding / inbox / OAuth-consent rules (M365); persistent tokens/refresh tokens.
```

---

## 🔍 Phase 1 — Assess Logging, Evasion & Persistence Surface

```
LOGGING COVERAGE
  1. Is the control-plane trail ON, multi-region, org-wide, centralised, retained, and alerting?
  2. Are DATA events logged where it matters (object reads, secret access)?
  3. Any accounts/regions/projects with logging off?

EVASION
  4. Can your foothold identity stop/delete/modify logging (StopLogging/DeleteTrail/sink delete/
     diagnostic-setting delete/audit-log exclusion)?
  5. Are there unlogged/less-logged paths or unmonitored regions?

PERSISTENCE
  6. Can you create identities/keys/trusts/SP creds/SA keys/triggers/forwarding rules?
  7. Is there alerting on exactly those persistence actions?
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Coverage gap (analysis): document that a trail is single-region / data events off / not
  centralised / no alerting → EVIDENCE: VERIFIED-by-analysis (config evidence; no action).
• Evasion CAPABILITY (don't actually blind prod): show your identity HAS StopLogging/DeleteTrail/
  sink-delete rights (permission analysis) → VERIFIED capability WITHOUT disabling logging.
  Actually stopping logging on a client is destructive — demonstrate the permission, don't use it
  (or do it only in a lab).
• Persistence (ROE, reversible): create a clearly-named throwaway test identity/key/trigger,
  show it persists + is (un)detected, then REMOVE it and confirm cleanup. Record it.
```

> Never disable/delete a client's logging to "prove" evasion — that destroys evidence and is high-impact. Prove the *capability* via permissions; demonstrate persistence only with a clearly-labelled, reversible artifact you delete.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Compromise + logging gap → undetected breach
  Any other page's chain executed where data events / central logging are off → exfil invisible.

Chain B — Disable logging → act freely (evasion)
  StopLogging/DeleteTrail/sink delete → subsequent actions unlogged → attacker operates blind to
  the defender. (The action itself should alert — if it doesn't, that's the finding.)

Chain C — Backdoor identity/trust → survives rotation (persistence)
  New user+keys / added role trust / external federation → access persists after the breached
  cred is rotated → incident "closed" but attacker remains.

Chain D — Event-triggered implant
  A dormant function/EventBridge/Scheduler rule re-establishes access on a trigger/schedule.

Chain E — M365/Entra persistence
  SP credential add / OAuth-consent / mail-forwarding rules survive password resets (→ Entra page).
```

---

## 🌍 Real-World Incidents

```
Logging disabled / gaps during intrusions
  Disabling cloud logging and exploiting coverage gaps to reduce dwell-time detection is a
  documented adversary behaviour. FACT: Likely as a class — cite the specific report.

Identity/trust & OAuth-consent persistence
  Backdoor identities, added federation/trust, and illicit OAuth consent persisting through
  remediation are well-documented (notably in cloud/M365 intrusions). FACT: Likely as a class —
  cite the specific advisory.
```

> Detection/persistence is a behaviour/config class, not a CVE list. Cite specific incident reports; confirm any ATT&CK ID on attack.mitre.org.

---

## 🧰 Tooling & Automation

```
• Config/coverage review — ScoutSuite / Prowler (logging, multi-region trail, data events,
  retention, alerting vs CIS); native describe-trails / diagnostic-settings / audit-config.
• IAM analysis — pmapper/CloudFox/AzureHound/PurplePanda for who can disable logging or create
  persistence (permission capability).
• Persistence hunting (blue + red) — enumerate identities/keys/trusts/SP creds/SA keys/triggers/
  forwarding rules; diff against a known-good baseline.
• Detection validation — tools like Stratus Red Team to SAFELY emit benign attack telemetry and
  verify alerts fire (lab/ROE).
```

> Version-aware: record versions. Prefer config + permission analysis; validate detections with benign, reversible telemetry (Stratus-style) in a lab or strictly under ROE — never disable prod logging.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain C** (backdoor identity + keys created; survives rotation; not alerted):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:L/SC:H/SI:H/SA:L

Reasoning:
  AV:N        remote (control-plane APIs).
  AC:L / AT:P low complexity given a foothold; Present precondition = sufficient create rights.
  PR:L        requires a foothold with identity-create permissions.
  UI:N        no victim interaction.
  VC:H / VI:H persistent access → ongoing read + write across what the backdoor grants.
  SC:H / SI:H subsequent systems reachable; durability is the aggravator (long dwell).
```

> EVIDENCE: reasoned, not official. A pure coverage gap (no active compromise) is lower and often scored as a weakness enabling others; active evasion/persistence scores higher. Centralised tamper-resistant logging + alerting on these exact actions is the control. Score by coverage + detectability + durability.

---

## 🛡️ Remediation

```
1. Turn logging ON everywhere. Multi-region + org-wide control-plane trail; enable DATA events
   for sensitive resources (S3/secret reads); all accounts/subscriptions/projects.
2. Centralise + make tamper-resistant. Ship logs to a separate, locked logging account/project;
   restrict who can modify/delete; immutable retention.
3. Alert on logging changes. StopLogging/DeleteTrail/sink delete/diagnostic-setting delete/
   audit-log exclusion must page immediately — treat as high severity.
4. Least-privilege the dangerous actions. Very few identities should be able to disable logging
   or create identities/keys/trusts/SP creds/SA keys.
5. Detect persistence. Alert on new users/roles/keys, added trusts/federation, SP credential
   adds, SA key creation, new event triggers, and mail-forwarding/OAuth-consent rules.
6. Eviction ≠ rotation. On incident, hunt and remove backdoor identities/trusts/keys/triggers,
   not just the known-compromised credential.
7. Validate detections regularly (benign telemetry) so you know alerts actually fire.
```

---

## 📡 Detection & Logging

```
• HIGH-SEV alert: any disable/delete/modify of trails/sinks/diagnostic settings/audit exclusions.
• Alert on IAM identity/key creation, role-trust / assume-role-policy changes, external
  federation, SP addPassword/addKey, SA key create, new directory/project role grants.
• Alert on new event-triggered functions / EventBridge / Scheduler rules.
• Alert on M365 mail-forwarding / inbox rules / new OAuth app consents.
• Monitor data-event logs for exfil-shaped reads; watch for activity in unmonitored regions.
• Baseline + diff identities/trusts/keys/triggers periodically.
```

---

## 🧩 Platform Notes

```
• AWS — org-wide multi-region CloudTrail + data events; central logging account; alert on
  StopLogging/DeleteTrail/PutEventSelectors; GuardDuty/Config for anomalies.
• Azure — Activity + Entra sign-in/audit logs to a central workspace; Defender for Cloud +
  Sentinel; alert on diagnostic-setting deletes and SP credential adds (→ Entra page).
• GCP — Cloud Audit Logs (Admin Activity always on; enable Data Access); central log sink;
  Security Command Center; alert on audit-log config changes and SA key creation (→ GCP page).
• M365 — unified audit log; alert on forwarding rules + OAuth consents (persistence).
```

---

## 🧪 Build-a-Lab

```
• In your own account: turn off data events / use a single-region trail; run a benign "exfil"
  read and show it's invisible; then enable org/data logging + central account and show it's caught.
• Create a clearly-named throwaway backdoor user+key; show it survives rotating another cred;
  add alerting on user/key creation and show it's detected; delete the backdoor.
• Stratus Red Team to emit benign attack telemetry and confirm your alerts fire.
```

Authorized accounts only; never disable prod logging; persistence artifacts are clearly labelled, reversible, and removed.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/logging-evasion-persistence/`](labs/logging-evasion-persistence/) — clone-and-run (`vulnerable_account.py` → `fixed_account.py`), offline (evasion proven as a permission; persistence is a reversible labelled artifact).

> **Your own sandbox account.** Prove the *capability* to blind logging and the *persistence* via a reversible, labelled artifact — never disable a client's prod logging.

**❌ Vulnerable** — the foothold identity can stop the trail, and nothing alerts on identity/trust creation:

```
Role 'dev' allows cloudtrail:StopLogging, cloudtrail:DeleteTrail, iam:CreateUser/CreateAccessKey
No alert on StopLogging / new IAM user / new access key.   # BUG: evasion + silent persistence
```

**🎯 Prove it** — show the capability (don't actually blind prod) + a reversible backdoor:

```bash
# EVASION as CAPABILITY (permission check, not action):
aws iam simulate-principal-policy --policy-source-arn <dev-role> --action-names cloudtrail:StopLogging
# => allowed  → EVIDENCE: VERIFIED capability WITHOUT stopping logging.
# PERSISTENCE (reversible, clearly-labelled test artifact, then remove):
aws iam create-user --user-name zz-lab-backdoor-DELETE-ME
aws iam create-access-key --user-name zz-lab-backdoor-DELETE-ME   # survives rotating the breached cred
aws iam delete-access-key ... ; aws iam delete-user --user-name zz-lab-backdoor-DELETE-ME   # cleanup
```

**✅ Fixed** — centralise + protect logs, least-priv the dangerous actions, alert on both:

```
Org-wide multi-region CloudTrail + data events → separate locked logging account (immutable retention).
Remove StopLogging/DeleteTrail from app roles. HIGH-SEV alert on: StopLogging/DeleteTrail/sink delete,
new IAM user/key, added role-trust/federation, SP addPassword, SA key create. Eviction != rotation.
```

> Prove evasion as a *permission*, persistence as a *reversible labelled artifact you delete*. Never destroy a client's audit trail to "prove" it.

---

## ✅ Tester's Checklist

```
[ ] Checked control-plane trail: on, multi-region, org-wide, centralised, retained, alerting
[ ] Checked DATA-event logging for sensitive resources (object/secret reads)
[ ] Found accounts/regions/projects with logging off
[ ] Checked whether the foothold identity CAN disable/delete/modify logging (capability, not action)
[ ] Checked alerting exists on logging changes (and on the persistence actions below)
[ ] Enumerated persistence options (identities/keys/trusts/federation/SP creds/SA keys/triggers/forwarding)
[ ] Demonstrated persistence only via a labelled, reversible artifact; removed it
[ ] Validated detections with benign telemetry (lab/ROE)
[ ] Graded EVIDENCE (coverage gap vs active evasion/persistence); scored CVSS v4.0 accordingly
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — logging-disable/coverage-gap evasion and identity/trust/consent persistence as documented adversary behaviours; cite the specific report.
- **FACT: Verify per account** — logging defaults and retention differ per provider/account; confirm actual config.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — prove evasion as a *capability* (permissions), not by disabling prod logging; persistence only via reversible labelled artifacts. CVSS vector is reasoned per-scenario.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Impair Defenses: Disable Cloud Logs; Create Account: Cloud Account; Event Triggered Execution (map IDs).
- AWS CloudTrail / Config / GuardDuty; Azure Monitor / Defender for Cloud / Sentinel; GCP Cloud Audit Logs / SCC docs.
- Stratus Red Team documentation.
- CIS Benchmarks (logging/monitoring sections); CSA CCM.
