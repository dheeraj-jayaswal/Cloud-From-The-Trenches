# Data Services & KMS Key-Policy Abuse — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Mobile, Cloud, AI/LLM & Agentic Security
>
> **Category:** Managed data stores & the keys protecting them · **MITRE ATT&CK:** Data from Cloud Storage / Unsecured Credentials / Transfer Data to Cloud Account *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)* · **Providers:** AWS RDS/DynamoDB/EBS/RDS-snapshots/KMS, Azure SQL/Storage/Key Vault, GCP Cloud SQL/BigQuery/KMS *(FACT: verify current behaviour)*
>
> **Severity:** Medium → Critical — the data services *are* the crown jewels, and KMS key policy is a second, often-overlooked authorization layer: a permissive key policy lets a principal decrypt data even when IAM says no.
>
> **Real-world impact:** Object storage (its own page) is only one data surface. Databases, data warehouses, disk/DB snapshots, and the KMS keys that encrypt all of it are where the actual sensitive data lives — and they have their own exfiltration and authorization quirks. The one most teams miss: **KMS key policies are a separate grant layer**. A key policy that allows `kms:Decrypt` to another account or `*` means encryption-at-rest protects nothing against that principal, regardless of IAM. This page covers data-service exfil paths and KMS key-policy/grant abuse.

---

## 🧭 How To Read This Page

**Fundamentals → The Catalogue → Phase 1 (map data + keys) → Phase 2 (prove safely) → Phase 3 (impact & chains) → Real-World → Tooling → CVSS v4.0 (reasoned) → Remediation → Detection → Platform notes → Build-a-Lab → Hands-On → Checklist → FACT summary → References.**

---

## 🟢 Start Here — Fundamentals

**The one idea:** "it's encrypted at rest" is only as strong as **who can use the key**. In cloud KMS, authorization to decrypt comes from the key policy *and* IAM — and the key policy can grant access the data owner never intended (cross-account, `*`, over-broad grants). Meanwhile the data services themselves offer exfil paths that don't look like "hacking": copy a snapshot to another account, export a table, read a replica. Assess both the data store and the key together.

**Why it's distinct from object storage / secrets:** object storage is one service; this is the broader data layer (DBs, warehouses, snapshots) plus the **KMS authorization layer** that sits under all encrypted services. A perfectly-IAM'd database whose KMS key policy allows a foreign account to decrypt is still exposed.

**Glossary:**

```
KMS key policy     The resource policy ON the key — a SEPARATE authorization layer from IAM.
kms:Decrypt grant  Permission to decrypt with a key; if over-broad, bypasses the data service's IAM.
KMS grant          A programmatic, delegated permission on a key (can be created/abused).
Snapshot/export    A copy of a DB/disk; shareable/exportable to other accounts — an exfil path.
Read replica / backup  Alternate copies of the data with their own access story.
Envelope encryption  Data encrypted with a data key, itself encrypted by a KMS key.
```

**The question per data store:**

```
1. WHAT sensitive data does it hold, and who can read/export/snapshot it?
2. Which KMS key encrypts it, and WHO can Decrypt (key policy + IAM + grants — incl. cross-account/*)?
3. Are there EXFIL paths (snapshot share, export, replica, backup) that bypass the obvious access controls?
```

---

## 📖 The Catalogue (what goes wrong)

```
KMS KEY POLICY / GRANTS
  • Key policy allows kms:Decrypt to another account or Principal "*" → decrypt bypasses data-service IAM.
  • Over-broad kms:CreateGrant / grants to unintended principals.
  • Default key policy left wide; no condition keys (e.g. kms:ViaService) constraining use.
  • A principal with kms:Decrypt but "no data access" can still decrypt exported ciphertext.

DATA-SERVICE EXFIL
  • DB/EBS snapshot shared cross-account or made public (→ Public-Exposure page) → restore + read.
  • Table/warehouse export (e.g. to a bucket) readable by unintended principals.
  • Read replicas / backups in a less-controlled account or region.
  • Public DB endpoints / weak DB auth (→ Public-Exposure page).
  • DynamoDB/BigQuery broad read via IAM; point-in-time backups exported.
```

---

## 🔍 Phase 1 — Map Data + Keys

```
1. Inventory data services (RDS/Aurora/DynamoDB/Redshift/BigQuery/Cloud SQL/Azure SQL/Storage) and
   their sensitivity.
2. For each: which KMS/Key Vault key encrypts it? Pull the KEY POLICY + grants — who can Decrypt
   (IAM + key policy + cross-account + "*")?
3. Map exfil paths: snapshot/backup sharing, exports, replicas, cross-region/account copies.
4. Flag any principal that can Decrypt or export beyond the intended data owners.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• KMS: analyse the key policy and show a principal (e.g. another account / "*") is granted kms:Decrypt
  → VERIFIED-by-analysis that encryption doesn't bind that principal. In a sandbox you own,
  decrypt a CANARY ciphertext you created with that principal → VERIFIED.
• Data-service exfil: in your own account, share a snapshot of a CANARY database to a second account
  you own, restore it, and read the canary → VERIFIED exfil path (your data only).
• Don't touch real data/keys on a client; prove the key-policy grant by analysis and demonstrate
  mechanics with your own canary.
```

> The KMS finding is usually **analysis of the key policy** (who can Decrypt) — that's the proof that "encrypted at rest" is bypassable for that principal. Demonstrate decryption/exfil only with your own canary data in accounts you own.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Permissive key policy → decrypt bypasses IAM
  Key policy allows another account kms:Decrypt → that account decrypts exported/replicated ciphertext
  → data breach even though the data service's IAM denies them.
Chain B — Snapshot share → cross-account data theft
  Share a DB/EBS snapshot to an attacker account → restore → read all data + embedded secrets
  (→ Secrets-In-Cloud, Cross-Account-Trust pages).
Chain C — Export → bucket → exfil
  Export a table/warehouse to a bucket readable by an unintended principal (→ Object-Storage page).
Chain D — Grant abuse → persistent decrypt
  kms:CreateGrant to an attacker principal → durable decrypt capability (→ Logging/persistence page).
Chain E — Public DB endpoint + weak auth → direct read
  (→ Public-Exposure page) → the data layer straight from the internet.
```

---

## 🌍 Real-World Incidents

```
Snapshot / backup exposure
  Cross-account or public DB/EBS snapshots enabling data theft are a documented class. FACT: Likely as
  a class — cite the specific case/report you use.
KMS key-policy / cross-account decrypt
  Over-broad key policies granting unintended decrypt are a known cloud-pentest finding. FACT: Likely
  as a class — confirm the specific source.
```

> Data/KMS exposure is a config class. Cite the specific incident/report; don't assert one from memory.

---

## 🧰 Tooling & Automation

```
• Config review — ScoutSuite / Prowler / native get-key-policy, list-grants, describe-db-snapshots
  (--include-public / shared), describe-snapshots --restorable-by.
• IAM+KMS analysis — pmapper/CloudFox incl. KMS decrypt reach; IAM Access Analyzer for key-policy
  external access.
• Exfil-path review — snapshot/backup sharing settings, export destinations, replica locations.
```

> Version-aware: KMS condition keys + default policies change; record them. Prove key-policy grants by analysis; demonstrate with your own canary in your own accounts.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain A** (a KMS key policy grants another account `kms:Decrypt` on the key encrypting a production DB):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N

Reasoning:
  AV:N / AC:L / AT:P  remote via KMS API; Present precondition = the permissive key-policy grant.
  PR:L                attacker needs the granted (other-account) principal.
  UI:N                no victim interaction.
  VC:H                high confidentiality impact (decrypt protected data); VI/VA none for pure decrypt.
  SC:H                subsequent systems = whatever that data covers.
```

> EVIDENCE: reasoned, not official. Score by **data sensitivity × who can decrypt/exfil**. A cross-account `kms:Decrypt` on crown-jewel data is high; pair with a privacy/regulatory note where PII is involved. Snapshot-share exfil scores by the data restored.

---

## 🛡️ Remediation

```
1. Lock KMS key policies. Grant kms:Decrypt/Encrypt only to the specific roles that need it; no
   cross-account/"*" unless deliberate + conditioned (kms:ViaService, aws:SourceAccount); audit grants.
2. Separate duties. The principal that manages the key ≠ the principal that uses the data; avoid a
   single role that both.
3. Control exfil paths. No public/cross-account snapshot or backup sharing; restrict exports to
   controlled destinations; keep replicas/backups in-account/region with the same controls.
4. Keep data services private + authed. No public DB endpoints (→ Public-Exposure); strong auth; least
   privilege on DynamoDB/BigQuery/etc.
5. Detect external access. IAM Access Analyzer on key policies + resource policies; alert on key-policy
   / grant changes and snapshot-sharing events.
6. CIS/benchmark the data + KMS config as a baseline.
```

---

## 📡 Detection & Logging

```
• Alert on KMS key-policy changes, CreateGrant, and cross-account/"*" decrypt grants; monitor Decrypt
  calls from unexpected principals/accounts.
• Alert on snapshot/backup ModifyDBSnapshotAttribute / share events and public exports.
• IAM Access Analyzer findings for externally-accessible keys and data resources.
```

---

## 🧩 Platform Notes

```
• AWS — KMS key policy is authoritative + additive with IAM; grants; kms:ViaService condition;
  ModifyDBSnapshotAttribute / ModifySnapshotAttribute for sharing; Access Analyzer covers KMS.
• Azure — Key Vault access policies vs RBAC (two models — don't leave both wide); SQL TDE + BYOK;
  storage account keys/SAS.
• GCP — Cloud KMS IAM (cloudkms.cryptoKeyDecrypter), CMEK; BigQuery authorized views/exports;
  Cloud SQL exports.
```

---

## 🧪 Build-a-Lab

```
• In your own account: create a KMS key + encrypt a canary; set the key policy to allow a second
  account you own to Decrypt; show that account decrypts the canary despite data-service IAM; then
  scope the key policy and show Decrypt denied.
• Share a canary DB snapshot to a 2nd account you own, restore + read, then unshare.
```

Your own accounts/keys/canary data; prove key-policy grants by analysis; demonstrate only with your own canary.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/data-services-kms/`](labs/data-services-kms/) — clone-and-run (`vulnerable_kms.py` → `fixed_kms.py`), offline; a KMS key-policy decrypt evaluator (no cloud).

**❌ Vulnerable** — a key policy allows a foreign account (and `*`) to `kms:Decrypt`:

```python
KEY_POLICY = [{"Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt"}]   # BUG: anyone can decrypt
CIPHERTEXT = "enc(CANARY-7F3A)"     # the DB's data key / exported ciphertext
```

**🎯 Prove it** — a principal with no data-service IAM still decrypts the canary via the key:

```bash
python3 vulnerable_kms.py
# principal 999999999999 (no DB access) -> kms:Decrypt allowed -> recovers CANARY-7F3A
# EVIDENCE: VERIFIED-by-analysis; encryption-at-rest doesn't bind this principal (key policy grants it).
```

**✅ Fixed** — key policy scoped to the specific app role + `kms:ViaService` condition:

```python
KEY_POLICY = [{"Effect": "Allow", "Principal": "arn:aws:iam::111111111111:role/db-app",
               "Action": "kms:Decrypt",
               "Condition": {"StringEquals": {"kms:ViaService": "rds.eu-west-1.amazonaws.com"}}}]
# foreign/* principals -> Decrypt denied; only the DB app role via RDS can decrypt
```

> "Encrypted at rest" is only as strong as **who can use the key**. Audit key policies + grants, not just IAM; kill cross-account snapshot/export exfil paths.

---

## ✅ Tester's Checklist

```
[ ] Inventoried data services + sensitivity (RDS/Dynamo/Redshift/BigQuery/Cloud SQL/Azure SQL/Storage)
[ ] For each: identified the encrypting key and pulled the KEY POLICY + grants (who can Decrypt)
[ ] Flagged cross-account/"*" kms:Decrypt, over-broad CreateGrant, wide default key policies
[ ] Mapped exfil paths: snapshot/backup sharing, exports, replicas, cross-region/account copies
[ ] Proved key-policy grants by analysis; demonstrated decrypt/exfil with your own canary in your own accounts
[ ] Graded by data sensitivity × who can decrypt/exfil; added privacy/regulatory note for PII
[ ] Used IAM Access Analyzer for externally-accessible keys/resources
[ ] Mapped to MITRE ATT&CK (data from cloud storage / transfer to cloud account); CIS/KMS benchmarks
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — cross-account/public snapshots and over-broad KMS key policies as documented classes; cite the specific case in a deliverable.
- **FACT: Verify per provider** — KMS authorization model (policy + IAM + grants + conditions), Key Vault's two access models, and default key policies differ; confirm actual config.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — key-policy analysis (who can Decrypt) = STRONG SIGNAL/VERIFIED-by-analysis; canary decrypt/exfil in your own accounts = VERIFIED; grade by data sensitivity × decrypt/exfil reach.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Data from Cloud Storage; Transfer Data to Cloud Account; Unsecured Credentials (map IDs).
- AWS KMS key policies / grants / `kms:ViaService`; RDS/EBS snapshot sharing; IAM Access Analyzer.
- Azure Key Vault access models; GCP Cloud KMS IAM / CMEK docs.
- CIS Benchmarks (KMS/data sections); ScoutSuite / Prowler / pmapper / CloudFox docs.
- Related: Object-Storage-Exposure · Secrets-In-Cloud · Public-Exposure-and-Network-Misconfig · Cross-Account-Trust-and-Organization-Attacks.
