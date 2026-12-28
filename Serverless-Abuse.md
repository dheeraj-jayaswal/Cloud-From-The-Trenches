# Serverless Abuse (Lambda / Functions / Cloud Run) — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Serverless function & container-service abuse · **MITRE ATT&CK:** Serverless Execution; Valid Accounts; Unsecured Credentials *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **CIS / OWASP:** CIS cloud benchmarks; OWASP Serverless Top 10 (dated — map to current app/cloud guidance) *(FACT: Verify)*
>
> **Severity:** Medium → Critical — a function runs with an IAM identity; app-level compromise becomes cloud compromise.
>
> **Real-world impact:** Serverless collapses "app bug" and "cloud identity" into one unit: a Lambda/Function/Cloud Run service executes attacker-reachable code **as an IAM role/SA**. So an injection or dependency flaw in a function doesn't stay in the app — it inherits the function's cloud permissions. I test the function's *code* and its *execution identity* together.

---

## 🧭 How To Read This Page

**Fundamentals → What Goes Wrong → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Platform notes → Build-a-Lab → Checklist → FACT summary → References.** Pairs with [IAM-Privilege-Escalation.md](IAM-Privilege-Escalation.md) (the role it runs as), [Secrets-In-Cloud.md](Secrets-In-Cloud.md) (env secrets), and [Cloud-Metadata-and-SSRF.md](Cloud-Metadata-and-SSRF.md) (function credential endpoints).

---

## 🟢 Start Here — Fundamentals

**What makes serverless its own attack class:** a function is event-triggered code with a cloud **execution identity** and a short-lived runtime. Three properties change the threat model:

```
1. CODE runs as a ROLE/SA   Any code-exec in the function (injection, deserialization, a
                            malicious dependency) acts with the function's cloud permissions.
2. CREDENTIALS are RIGHT THERE  The execution role's temp creds are in the environment
                            (env vars / a credentials endpoint) — trivially read once you run code.
3. EVENT-DRIVEN inputs      Triggers (HTTP/API GW, queue, storage event, DB stream) are the
                            attack surface; event data is attacker-influenceable (injection).
```

**The core failure:** functions are routinely given **over-broad roles** ("just make it work"), store **secrets in env vars**, and trust **event data**. Combine any code-exec with an over-broad role and you have cloud compromise from an app bug. Short runtimes make persistence harder but don't stop a single-shot credential theft.

**Glossary:**

```
Execution role / runtime SA   The IAM identity the function runs as (AWS Lambda role / GCP
                              Cloud Run|Functions SA / Azure Functions managed identity).
Trigger / event source        What invokes the function (API Gateway/HTTP, queue, storage, cron).
Function env vars             Common (bad) place for secrets; also holds the runtime cred hints.
Cold/warm start               Reused execution environments can leak state between invocations.
Layer / dependency            Shared code/deps a function pulls in (supply-chain surface).
```

---

## 📖 What Goes Wrong (the catalogue)

```
• Over-broad execution role → code-exec in the function = broad cloud access (→ IAM page).
• Secrets in env vars → read instantly once you run code or can read config (→ Secrets page).
• Event-data injection → command/SQL/SSRF/deserialization from trigger input → code-exec.
• Vulnerable/malicious dependency or layer → RCE in the function (→ Registry/supply-chain).
• SSRF from the function → metadata/credential endpoint → the role's creds (→ metadata page).
• Writable function code / deploy access → implant a backdoor that runs as the role.
• Public function URL / open API Gateway / unauthenticated trigger → direct invoke.
• Shared mutable state / warm-start leakage → data from prior invocations.
• Excessive event permissions (e.g. function can read a whole bucket/queue/table).
```

---

## 🔍 Phase 1 — Enumerate Functions & Their Identity

```
1. Inventory functions (Lambda/Functions/Cloud Run) and their TRIGGERS (HTTP/API GW, queue,
   storage, cron). Which are publicly invokable / unauthenticated?
2. For each: what EXECUTION ROLE/SA, and how broad? (→ IAM page). Over-privileged = the finding.
3. Env vars / config — secrets present? (→ Secrets page).
4. Code & deps — injection sinks in event handling? vulnerable/odd dependencies/layers?
5. Egress — can the function reach the metadata/credential endpoint, the internet, internal
   services? (SSRF → creds).
6. Deploy path — who can update function code (→ CICD / IAM)?
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Over-broad role (analysis): show the execution role's policy grants far more than the task
  needs → EVIDENCE: STRONG SIGNAL / VERIFIED-by-analysis, no exploit.
• Code-exec via event (benign): if an injection sink exists, prove code-exec with a benign
  canary (echo a marker / read a non-sensitive env var), NOT a destructive payload.
• Credential reach: from benign code-exec, show the execution-role creds are readable from the
  environment (confirm identity read-only, e.g. sts get-caller-identity) → VERIFIED; don't wield.
• Unauthenticated trigger: show a public function URL / open trigger invokes → VERIFIED.
```

> Prove with a benign canary and read-only identity confirmation. The function's creds are live and inherit its (often broad) role — confirm reach, don't pivot beyond ROE.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Event injection → code-exec → execution-role creds → cloud (→ IAM page)
  Injection in event handling runs code as the function → read the role's creds → act with its
  (over-broad) permissions → escalate.

Chain B — Secrets in env → lateral movement (→ Secrets page)
  DB/API creds in function env → directly access those services.

Chain C — Function SSRF → metadata/cred endpoint → role creds (→ metadata page)
  Function makes attacker-controlled request → credential endpoint → role token.

Chain D — Malicious dependency/layer → RCE in function (→ Registry/supply-chain)
  Poisoned dep or shared layer runs as the function.

Chain E — Deploy access → backdoored function
  Ability to update function code → implant that runs as the role on every invocation (persistence).

Chain F — Over-broad event permissions → data
  Function role can read an entire bucket/queue/table → bulk data via the function.
```

---

## 🌍 Real-World Incidents

```
Over-privileged function roles & env-var secrets (recurring class)
  A staple of serverless assessments: functions with broad roles and secrets in env turn an
  app bug into cloud access. FACT: Likely as a class — cite the specific report.

Serverless dependency / event-injection research
  Research on injection via event sources and malicious dependencies in functions.
  FACT: Likely as a class — cite the specific paper/write-up.
```

> Serverless risk is config + app-sec combined, not a CVE list. Cite specific reports; pull any CVE from its primary source.

---

## 🧰 Tooling & Automation

```
• Cloud enumeration — CloudFox / ScoutSuite / Prowler (functions, their roles, env, public URLs,
  triggers) against CIS.
• IAM analysis — pmapper/Access Analyzer (AWS) / PurplePanda (GCP) / AzureHound for the
  execution identity's reach (→ IAM page).
• App-sec testing — standard injection/deserialization/SSRF testing against the trigger input.
• SCA — Trivy/Grype over the function package/layers for vulnerable deps.
• Native read-only — list functions, get-policy / get-function-configuration, describe triggers.
```

> Version-aware: record versions. Prove over-privilege by analysis; use benign canaries for code-exec; confirm creds read-only.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain A** (unauthenticated event injection → code-exec → over-broad execution-role creds → cloud escalation):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N        remote (HTTP/event trigger).
  AC:L / AT:N straightforward injection; no special precondition.
  PR:N / UI:N unauthenticated public trigger, no interaction.
  VC/VI/VA:H  code runs as the role → full impact within its (broad) scope.
  SC/SI/SA:H  subsequent systems reachable with the stolen role.
```

> EVIDENCE: reasoned, not official. A least-privilege execution role with no env secrets and authenticated triggers drops this sharply (code-exec yields little). Score by the role's actual scope + trigger auth.

---

## 🛡️ Remediation

```
1. Least-privilege execution role/SA — scope to exactly what the function needs; one role per
   function; no wildcards (→ IAM page). This is the single biggest control.
2. No secrets in env vars — use the secret store + runtime fetch (→ Secrets page).
3. Validate event input — treat trigger data as untrusted; prevent injection/deserialization/
   SSRF; block function egress to metadata/link-local and unneeeded destinations.
4. Authenticated triggers — no unauthenticated public function URLs / open API Gateway unless
   intended; require auth/authz at the gateway.
5. Dependency hygiene — SCA on packages/layers; pin + verify; minimal runtime (→ Registry page).
6. Guard the deploy path — least-privilege who-can-update-code; signed/reviewed deploys (→ CICD).
7. Short timeouts + resource caps (also bounds abuse/cost; → logging/consumption).
8. Monitor invocations + the role's cloud API use (detections below).
```

---

## 📡 Detection & Logging

```
• Alert on execution-role credential use from outside the function context (creds exfiltrated).
• Monitor function invocation anomalies (spikes, unexpected sources, errors).
• Flag function egress to metadata/link-local or unexpected destinations.
• Alert on function code/config updates (backdoor implant) and new public function URLs.
• SCA alerts on vulnerable function dependencies/layers.
```

---

## 🧩 Platform Notes

```
• AWS Lambda — execution role is the crown jewel; env-var secrets common; API Gateway auth;
  check resource-based policy for public invoke.
• GCP Cloud Functions / Cloud Run — runs as an SA (often default); check ingress settings
  (allow-unauthenticated), SA scope (→ GCP page).
• Azure Functions — managed identity + app settings; check anonymous auth level + identity scope
  (→ Entra page).
• All — the function's cloud identity is the impact multiplier; test code AND identity together.
```

---

## 🧪 Build-a-Lab

```
• Deploy a function with an over-broad role + a secret in env + an injectable HTTP trigger;
  prove benign code-exec → read role creds (identity only); then scope the role, move the secret
  to a store, validate input, and re-test.
• CloudGoat / community serverless-goat labs for guided practice.
```

Authorized accounts only; benign canaries; confirm creds read-only; don't pivot beyond ROE.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/serverless-abuse/`](labs/serverless-abuse/) — clone-and-run (`vulnerable_function.py → fixed_function.py`), offline, no cloud (offline, simulated shell).

> **Your own sandbox function.** The key idea: a function runs AS an IAM identity, so injection/SSRF there inherits that role.

**❌ Vulnerable (AWS Lambda)** — event data flows into a shell call + an over-broad execution role:

```python
import os, subprocess
def handler(event, _):
    name = event["name"]                              # attacker-controlled event field
    return subprocess.check_output(f"echo Hello {name}", shell=True)   # BUG: command injection
# execution role has s3:* / secretsmanager:* (BUG: far more than this function needs)
```

**🎯 Prove it** — inject via the event, then abuse the inherited execution-role creds:

```bash
# inject a canary command through the event field:
aws lambda invoke --function-name lab-fn --payload '{"name":"$(id>/tmp/c; cat /tmp/c)"}' out.json; cat out.json
# from within the function, the execution-role creds live in env/metadata → inherit the role's reach:
#   env AWS_ACCESS_KEY_ID / aws sts get-caller-identity → the function's role → s3/secrets it can touch.
# EVIDENCE: VERIFIED injection + over-broad role (sandbox). Also check env-var secrets + SSRF->creds.
```

**✅ Fixed** — no shell on untrusted input + least-privilege execution role + secrets by reference:

```python
return f"Hello {html.escape(event['name'])}"    # no shell; validate/encode input
# execution role: ONLY the exact actions/resources this function needs (no s3:*/secrets:*)
# secrets via Secrets Manager reference, not plaintext env (see Secrets-In-Cloud page)
```

> Scope the execution role as if the function were public — because a reachable injection/SSRF makes it so.

---

## ✅ Tester's Checklist

```
[ ] Inventoried functions + triggers; flagged unauthenticated/public invoke
[ ] Assessed each execution role/SA scope (over-broad = finding) (→ IAM page)
[ ] Checked env vars/config for secrets (→ Secrets page)
[ ] Tested event-data injection/deserialization/SSRF sinks with benign canaries
[ ] Ran SCA on function packages/layers (→ Registry/supply-chain)
[ ] Checked function egress to metadata/link-local (→ metadata page)
[ ] Checked who can update function code (deploy path → CICD/IAM)
[ ] Proved code-exec benignly; confirmed role creds read-only; no further pivot
[ ] Graded EVIDENCE; scored CVSS v4.0 on role scope + trigger auth
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — over-privileged execution roles, env-var secrets, and event-injection as the primary serverless risks; cite the specific report.
- **FACT: Verify** — OWASP Serverless Top 10 is dated; map to current app/cloud guidance. Provider trigger-auth defaults vary — check per function.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — over-privilege shown by analysis = STRONG SIGNAL; benign code-exec + read-only cred confirmation = VERIFIED. CVSS vector is reasoned per-scenario.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Serverless Execution; Valid Accounts; Unsecured Credentials (map IDs).
- AWS Lambda / API Gateway security docs; GCP Cloud Functions / Cloud Run ingress & SA docs; Azure Functions auth docs.
- OWASP Serverless Top 10 (note its date) + current OWASP app guidance.
- CloudFox / ScoutSuite / Prowler documentation; CIS cloud benchmarks.
