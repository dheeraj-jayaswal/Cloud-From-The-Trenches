# Secrets in Cloud (KMS, Secrets Manager, Params & Env) — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Cloud secrets & key management abuse · **MITRE ATT&CK:** Unsecured Credentials; Credentials from Password Stores; Data from Cloud Storage *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **CIS / Provider:** KMS/Secrets Manager/Key Vault/Secret Manager controls *(FACT: Verify per engagement)*
>
> **Severity:** Medium → Critical — secrets are the universal pivot; one leaked key often unlocks the whole chain.
>
> **Real-world impact:** Secrets management is where cloud compromises *propagate*. I hunt secrets everywhere they pile up — env vars, instance user-data, CI/CD variables, Terraform state, Lambda config, container layers, Git history, and the secret stores themselves — because a single recovered credential usually turns a foothold into lateral movement and escalation.

---

## 🧭 How To Read This Page

**Fundamentals → Where Secrets Hide → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Provider notes → Build-a-Lab → Checklist → FACT summary → References.** Pairs with [IAM-Privilege-Escalation.md](IAM-Privilege-Escalation.md) (what a recovered secret escalates into) and [Object-Storage-Exposure.md](Object-Storage-Exposure.md) (state/backups full of secrets).

---

## 🟢 Start Here — Fundamentals

**Two different problems, both called "secrets":**

```
  SECRETS SPRAWL   Credentials scattered in places they shouldn't be — env vars, user-data,
                   CI variables, Terraform state, code/Git history, container images, logs.
                   The attack is: find them and reuse them.

  SECRET-STORE ABUSE  The managed stores (KMS/Secrets Manager/Key Vault/Parameter Store/
                   GCP Secret Manager) are themselves IAM-gated — if your identity can READ
                   a secret or DECRYPT with a key, you get the plaintext. The attack is: your
                   permissions over the store are too broad.
```

**The key insight about KMS-style services:** the service protects the *key material*, but access to **use** the key (decrypt/encrypt/sign) is an IAM permission. If a low-priv identity has `kms:Decrypt` on a powerful key, or `secretsmanager:GetSecretValue` on a secret, the "vault" hands over the plaintext. So secret security in cloud is mostly an **authorization** problem, not a crypto one.

**Why secrets are THE pivot:** cloud attacks chain through identities, and secrets *are* identities (or unlock them). A recovered database password, API key, service-account key, or another role's access key is usually the edge that turns "I'm on one box" into "I'm in the account / other systems / on-prem."

**Glossary:**

```
Secrets Manager / Key Vault / Secret Manager  Managed secret stores (AWS/Azure/GCP).
KMS / Key Vault keys / Cloud KMS  Managed key services; access to USE a key is IAM-gated.
Parameter Store (SSM)  AWS config/secret store; SecureString params are KMS-encrypted.
User-data / custom-data  Instance bootstrap scripts — a classic place secrets get pasted.
Secrets sprawl     Credentials duplicated across env/CI/state/images/history.
Envelope encryption  Data encrypted with a data key, which is encrypted by a KMS key.
```

---

## 📖 Where Secrets Hide (the hunting map)

```
• Environment variables — Lambda/Functions config, container env, task definitions, app env.
• Instance user-data / custom-data / startup scripts — readable via metadata (→ metadata page)
  or describe-* with the right permission.
• CI/CD variables & logs — pipeline secrets, often broadly scoped (→ CICD repo).
• Terraform/Pulumi state — frequently contains plaintext secrets; often in a bucket (→ storage page).
• Code & Git history — committed keys; check history, not just HEAD.
• Container images / layers — baked-in secrets in intermediate layers.
• The managed secret stores — if your identity can GetSecretValue / access Key Vault / KMS Decrypt.
• Parameter Store SecureString — decryptable if you have kms:Decrypt on the backing key.
• Logs / exception traces / backups / snapshots — secrets leak into all of these.
```

---

## 🔍 Phase 1 — Enumerate Secret Access

```
1. From the foothold identity: what secret-store permissions do you have?
   (secretsmanager:GetSecretValue, ssm:GetParameter(s) + kms:Decrypt, Key Vault get, GCP
   secretmanager.versions.access, kms decrypt.)
2. List secrets/keys you can see; note which you can READ vs just list.
3. Hunt sprawl: read instance user-data; dump Lambda/task/container env; check CI variables;
   read Terraform state; scan readable storage/backups; check Git history.
4. Map keys: which KMS/Key Vault keys can your identity USE (decrypt/sign)? What do they
   protect (EBS, RDS, S3, SecureString)?
5. For every secret found, identify WHAT it unlocks (DB, API, another identity) → chain.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Store read: retrieve a secret you're (over-)permitted to read; confirm it's a real secret
  by its shape/metadata → EVIDENCE: VERIFIED over-broad secret access. Redact the value;
  do NOT use it beyond confirming validity read-only (e.g. identify the identity it is).
• Sprawl: show a secret recovered from env/user-data/state/history → VERIFIED sprawl. Record
  location + type, redact value.
• KMS: show your identity can kms:Decrypt a powerful key / decrypt a SecureString → VERIFIED.
• Validity check (ROE): minimally confirm a recovered credential works (whoami-style), then
  STOP; treat as live (report redacted, recommend rotation). Don't exercise its full power.
```

> Secrets are live credentials. Recover, confirm validity minimally, redact in the report, recommend rotation — never use a found secret to actually pivot on a client system beyond the agreed scope.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Env/user-data secret → lateral movement
  A DB password / API key in env or user-data → access that datastore/service directly.

Chain B — Terraform state (storage) → secret sprawl → escalation (→ storage + IAM pages)
  State in a readable bucket contains an access key / SA key → reuse → more access → admin.

Chain C — Over-broad GetSecretValue / Key Vault → mass secret theft
  A low-priv role with store-wide read → pull every secret → unlock everything they protect.

Chain D — kms:Decrypt on a powerful key → data + SecureString decryption
  Decrypt encrypted snapshots/objects/SecureString params the key protects.

Chain E — SSRF/role → secrets (→ Cloud-Metadata-and-SSRF.md)
  Instance role with secret-store read → pull app secrets from a stolen role.

Chain F — CI/CD secret → cloud deploy creds (→ CICD repo)
  Pipeline variables hold broad cloud creds → deploy as a powerful identity.
```

---

## 🌍 Real-World Incidents

```
Secrets in Terraform state / CI / env (recurring class)
  Credentials recovered from plaintext state files, CI variables/logs, and env vars are a
  staple of cloud compromise chains. FACT: Likely as a class — cite the specific report.

Long-lived key leakage
  Static access keys / SA keys leaked in code, images, or storage drive many incidents;
  short-lived creds are the mitigation. FACT: Likely as a class — cite your source.
```

> Secrets abuse is a sprawl/authorization class, not a CVE list. Cite the specific report; don't invent figures.

---

## 🧰 Tooling & Automation

```
• Secret scanners — gitleaks / trufflehog over code, Git history, and readable storage;
  scan container images (layers) too.
• Cloud enumeration — CloudFox (dumps env/user-data/secret references), ScoutSuite/Prowler
  (over-broad secret/KMS permissions vs CIS), pmapper (who can read which secret/use which key).
• Native read-only — secretsmanager list-secrets; ssm describe-parameters; kms list-keys +
  policy; az keyvault secret list; gcloud secrets list.
• Terraform state inspection — read state from its backend bucket (→ storage page).
```

> Version-aware: record versions. Recover and confirm read-only; don't actually wield found secrets against client systems beyond ROE.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain C** (low-priv identity with store-wide `GetSecretValue` → reads all application secrets):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:L/SC:H/SI:H/SA:L

Reasoning:
  AV:N        remote (control-plane API).
  AC:L / AT:N straightforward with the permission; no special precondition.
  PR:L        requires a low-priv identity/foothold.
  UI:N        no victim interaction.
  VC:H        all stored secrets disclosed.
  VI:H        the secrets unlock write access to the systems they authenticate to.
  SC:H / SI:H subsequent systems (every service those secrets reach).
```

> EVIDENCE: reasoned, not official. A single low-value secret scores lower; store-wide read or a KMS key protecting critical data scores at the top. Score by what the recovered secrets unlock.

---

## 🛡️ Remediation

```
1. Use managed secret stores, least-privilege. Scope GetSecretValue / Key Vault get / GCP
   secret access per-secret per-identity; no store-wide read for app/low-priv roles.
2. Lock down KMS. Scope kms:Decrypt/Encrypt/Sign to specific keys and identities; use key
   policies + grants; separate keys by sensitivity; don't let low-priv roles decrypt critical keys.
3. Kill sprawl. No secrets in env/user-data/CI logs/Terraform state/code/images. Inject at
   runtime from the store; use encrypted remote state with locked access; scan CI/Git/images.
4. Short-lived over static. Prefer roles/federation/workload identity over long-lived keys;
   rotate; inventory and expire keys.
5. Encrypt state & backups; restrict who can read the state bucket (→ storage page).
6. Rotate on exposure. Any secret found in a pentest = rotate it; assume compromise.
7. Monitor. Alert on bulk secret reads, kms:Decrypt spikes, and secret access from unexpected
   identities/IPs.
```

---

## 📡 Detection & Logging

```
• Alert on bulk/unusual GetSecretValue / Key Vault secret reads / GCP secret access.
• Alert on kms:Decrypt volume/anomalies and on decrypts by unexpected principals.
• Flag secret access from a new IP/identity, or right after a role is assumed (SSRF chain).
• Scan repos/CI/images continuously for committed secrets; alert and rotate.
• Monitor reads of the Terraform state bucket.
```

---

## 🧩 Provider / Platform Notes

```
• AWS — Secrets Manager + SSM SecureString (KMS-backed); scope GetSecretValue + kms:Decrypt
  tightly; user-data is readable via metadata — never put secrets there.
• Azure — Key Vault (secrets/keys/certs); use access policies/RBAC + private endpoints; watch
  custom-data and App Service config.
• GCP — Secret Manager + Cloud KMS; scope secretmanager.versions.access and kms decrypt; avoid
  broad default-SA access.
• Cross-cutting — Terraform state, CI variables, and container env are the biggest sprawl
  sources; treat them as secret stores and lock down accordingly.
```

---

## 🧪 Build-a-Lab

```
• In your own account: give a low-priv role store-wide GetSecretValue + kms:Decrypt; recover a
  planted benign "secret"; then scope per-secret/per-key and show it's blocked.
• Plant a benign key in env/user-data/Terraform state; recover it with CloudFox/gitleaks;
  then move it to the store + runtime injection and re-scan clean.
• CloudGoat scenarios covering secrets/KMS.
```

Authorized accounts only; planted benign secrets; recover + confirm read-only; rotate anything real.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/secrets-in-cloud/`](labs/secrets-in-cloud/) — clone-and-run (`vulnerable_config.py → fixed_config.py`), offline, no cloud (offline, canary secret).

> **Your own sandbox, dummy canary secret.** Show a secret recoverable from where it shouldn't live — env/IaC/logs — not by cracking KMS.

**❌ Vulnerable** — a secret pasted into plaintext env vars / Terraform state instead of a secrets manager:

```hcl
resource "aws_lambda_function" "app" {
  environment { variables = { DB_PASSWORD = "CANARY-7F3A-dbpw" } }   # BUG: plaintext in config + state
}
```

**🎯 Prove it** — recover it from the places secrets leak (env, state, image layers, logs):

```bash
aws lambda get-function-configuration --function-name app --query 'Environment.Variables'  # => CANARY-7F3A-dbpw
grep -r "CANARY-" terraform.tfstate                 # plaintext in state
# also: docker history / layer inspect; CloudWatch logs; CI job logs. EVIDENCE: VERIFIED recovery.
```

**✅ Fixed** — store in a secrets manager, inject at runtime by reference, least-privilege read:

```hcl
environment { variables = { DB_SECRET_ARN = aws_secretsmanager_secret.db.arn } }   # reference, not value
# app fetches at runtime via IAM (scoped secretsmanager:GetSecretValue on THIS secret only);
# rotate the leaked value NOW, enable rotation, keep secrets out of state (mark sensitive / remote encrypted state).
```

> A secret's blast radius = what it unlocks. Treat any secret found in env/state/image/logs as compromised and rotate.

---

## ✅ Tester's Checklist

```
[ ] Enumerated the foothold identity's secret-store + KMS permissions (read vs list)
[ ] Listed readable secrets/keys and what each protects/unlocks
[ ] Hunted sprawl: env, user-data, CI vars/logs, Terraform state, Git history, images, logs
[ ] Checked kms:Decrypt / key-use rights on powerful keys (incl. SecureString backing keys)
[ ] For each secret: identified the downstream system it unlocks (chain)
[ ] Recovered + confirmed validity read-only; redacted values; recommended rotation
[ ] Linked to escalation (→ IAM) and storage (→ state/backups) chains
[ ] Graded EVIDENCE; scored CVSS v4.0 by what the secrets unlock
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — secrets sprawl (state/CI/env/history) and over-broad secret/KMS permissions as primary cloud pivots; cite the specific report.
- **FACT: Verify per engagement** — provider secret-store/KMS behaviours and defaults; re-check the account's actual permissions.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — recover + confirm read-only; found secrets are live (redact, rotate). CVSS vector is reasoned per-scenario.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Unsecured Credentials; Credentials from Password Stores (map IDs here).
- AWS Secrets Manager / SSM Parameter Store / KMS docs; Azure Key Vault; GCP Secret Manager / Cloud KMS.
- gitleaks / trufflehog / CloudFox documentation.
- CIS Benchmarks (KMS/secrets sections); CSA CCM.
- CloudGoat (lab reference).
