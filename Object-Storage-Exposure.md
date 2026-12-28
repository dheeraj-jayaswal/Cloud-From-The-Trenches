# Object Storage Exposure (S3 / Blob / GCS) & Snapshots — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Public/misconfigured object storage & disk snapshots · **MITRE ATT&CK:** Data from Cloud Storage Object; Exfiltration Over Web Service *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **CIS / Provider:** S3/Blob/GCS public-access & encryption controls *(FACT: Verify current defaults per engagement)*
>
> **Severity:** Medium → Critical — the classic cloud data breach is an exposed bucket or a public snapshot.
>
> **Real-world impact:** Open object storage is the most reported cloud data-leak class. The twist testers miss: even after providers tightened *bucket* defaults, data still leaks via **cross-account grants, presigned URLs, public snapshots/AMIs, and overly-broad read roles** — not just "public bucket."

---

## 🧭 How To Read This Page

**Fundamentals → What Leaks & How → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Provider notes → Build-a-Lab → Checklist → FACT summary → References.**

---

## 🟢 Start Here — Fundamentals

**The object-storage model (provider-agnostic):** data lives in **containers** (S3 bucket / Azure blob container / GCS bucket) as **objects**, with access governed by several overlapping layers — and a leak can come from *any* layer, which is why "the bucket isn't public" is not the end of the test:

```
   Access layers (each can leak independently):
     • Container/account public-access settings  (S3 Block Public Access, etc.)
     • Resource policy (bucket policy / IAM)      → may grant *, or another account
     • ACLs (legacy)                              → object-level grants
     • Identity permissions (who can read via the API with creds)
     • Presigned / SAS URLs                       → time-boxed public links to private objects
     • Snapshots / images (EBS/managed-disk/AMI)  → a separate "storage" that gets shared public
```

**FACT: defaults improved, but don't assume them.** Since **April 2023, new S3 buckets have Block Public Access on and ACLs disabled by default**, and new buckets get default encryption — *existing* buckets and *cross-account* grants were not changed. Azure/GCP have their own public-access controls. Always check the **account's actual** settings, not the documented default. **FACT: Likely (corroborated), verify per account.**

**Why snapshots matter as much as buckets:** a disk **snapshot** or machine **image** (AMI) is a full copy of a volume — if shared publicly or cross-account, an attacker can restore it in their own account and read everything (including secrets, keys, databases). Public snapshots/AMIs are a quieter but equally severe exposure than a public bucket.

**Glossary:**

```
Bucket/container   The storage namespace holding objects.
Block Public Access (BPA)  S3 account/bucket setting that overrides policies granting public access.
Cross-account grant  A policy allowing another AWS account/principal to read — a common leak.
Presigned URL / SAS token  A time-boxed signed link granting access to a private object.
Snapshot / AMI     A copy of a disk/volume or machine image; dangerous if shared public/cross-account.
Object enumeration  Listing/reading objects once read is (mis)granted.
```

---

## 📖 What Leaks & How (the catalogue)

```
• Public bucket/container → anonymous list/read of all objects.
• Over-permissive bucket policy / ACL → "*" or another account can read/write.
• Cross-account read grant → a partner/attacker account reads your data (survives BPA on new buckets).
• Identity over-grant → a low-priv role has s3:GetObject * / storage.objects.get on everything.
• Presigned/SAS URL leakage → long-lived signed links shared/logged/cached = public access.
• Public snapshots / AMIs / managed-disk → restore in attacker account → full data (+ secrets).
• Writable storage → poison static assets / deploy artifacts / ML data (→ integrity, supply chain).
• Storage used by other services → website/CDN origin, Terraform state (secrets!), logs, backups.
```

---

## 🔍 Phase 1 — Finding Exposed Storage

```
1. From OUTSIDE (unauth): enumerate the org's buckets/containers (naming patterns, DNS,
   web-app references, public datasets); test anonymous list/read.
2. From a FOOTHOLD identity: enumerate what storage the identity can read/write; look for
   GetObject */ broad storage roles.
3. Check POLICIES not just BPA: bucket policies / ACLs for "*" and cross-account principals.
4. Snapshots/images: list public and cross-account-shared EBS snapshots / AMIs / managed-disk
   / RDS snapshots in the target's account(s).
5. Presigned/SAS: look for long-lived signed URLs in app responses, logs, repos, tickets.
6. High-value content: Terraform/state files, backups, .env, DB dumps, ML datasets, logs.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Public/anon read: list the bucket and read ONE non-sensitive object (or just the object
  listing / a metadata HEAD) → EVIDENCE: VERIFIED exposure. Don't bulk-download real data.
• Cross-account/over-grant: from an authorized test identity, demonstrate read of an object
  you shouldn't reach → VERIFIED. Record the object key, don't exfiltrate contents.
• Public snapshot: show the snapshot/AMI is listed as public/shared (describe-* with the
  public filter) → VERIFIED exposure WITHOUT restoring it. Restoring to read data is real
  impact — ROE only, on your own account.
• Presigned URL: show a discovered signed URL still resolves (fetch headers / a benign object).
```

> Prove exposure with a listing / one benign object / a HEAD request. Never bulk-exfiltrate real data or restore a client's snapshot to "prove" it — the exposure is proven by access, not by taking the data.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Public/over-granted bucket → data breach
  Anonymous or cross-account read of PII/financial/IP data → disclosure at scale.

Chain B — Terraform/state or backup in storage → secret sprawl → escalation
  State files and backups frequently contain credentials/keys → reuse to access more
  (→ Secrets page, → IAM-Privilege-Escalation.md).

Chain C — Public snapshot/AMI → restore → full volume (+ secrets)
  Restore the shared snapshot in the attacker's account → read disks, embedded creds, DBs.

Chain D — Writable storage → supply-chain / defacement (integrity)
  Writable web/CDN origin or deploy-artifact bucket → poison assets/artifacts consumed
  downstream.

Chain E — SSRF/role → storage (→ Cloud-Metadata-and-SSRF.md)
  A stolen instance role with s3:GetObject * reads everything the role can see.
```

---

## 🌍 Real-World Incidents

```
Exposed-bucket breaches (long-running class)
  Years of high-profile leaks from misconfigured S3/Blob/GCS (public buckets, broad grants).
  FACT: Likely as a class — cite the specific breach/advisory you reference.

Public EBS snapshots / AMIs research
  Researchers have repeatedly found sensitive data in publicly-shared snapshots/AMIs.
  FACT: Likely as a class — cite the specific talk/report.

Capital One (2019)
  The data read was ultimately in S3 (reached via the SSRF→role chain). FACT: Verified for
  Capital One specifically (see metadata page).
```

> Data-exposure is a misconfiguration class, not a CVE list. Cite the specific breach/report; don't invent figures.

---

## 🧰 Tooling & Automation

```
• Unauth enumeration — bucket-name brute/permutation tools; GrayHatWarfare-style public-bucket
  search; DNS/web crawling for storage references.
• Config/exposure scanners — ScoutSuite, Prowler, CloudFox (lists public buckets, public
  snapshots/AMIs, cross-account shares) against CIS.
• Native CLIs (read-only) — aws s3api get-bucket-policy / get-public-access-block /
  list-objects; ec2 describe-snapshots --filters public; az storage / gcloud storage equivalents.
• Secret scanners — over any readable storage contents (state/backups) for keys.
```

> Version-aware: record versions. Prefer listing/metadata reads; never bulk-download real data or restore client snapshots to demonstrate.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain A** (anonymous public read of a bucket containing confidential/PII data):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N

Reasoning:
  AV:N        remote, over the internet.
  AC:L / AT:N anonymous read; no special precondition.
  PR:N / UI:N unauthenticated, no interaction.
  VC:H        high confidentiality loss of the exposed data.
  VI/VA:N     read-only exposure (writable storage would raise VI).
  SC:L        limited subsequent-system impact unless the data contains creds (then chain
              to escalation and re-score higher).
```

> EVIDENCE: reasoned, not official. A public snapshot restorable to full volumes with secrets, or storage holding live credentials, raises VI/SC sharply (becomes an escalation chain). Score by what's actually exposed.

---

## 🛡️ Remediation

```
1. Block Public Access at the ACCOUNT level (S3), not just per bucket; keep ACLs disabled;
   use equivalent Azure (public access level = private, disable anonymous) and GCP (uniform
   bucket-level access, no allUsers/allAuthenticatedUsers) controls.
2. Audit POLICIES, not just BPA. Remove "*" and unneeded cross-account principals from bucket
   policies/ACLs; use Access Analyzer (AWS) / equivalents to find external access.
3. Lock down snapshots/images. Enable block-public-access for snapshots/AMIs; remove public/
   stale cross-account shares; encrypt snapshots.
4. Least-privilege storage roles. No s3:GetObject * / storage.objects.get on everything; scope
   to prefixes/buckets the workload needs.
5. Presigned/SAS hygiene. Short expiry; don't log/cache signed URLs; scope to single objects.
6. Encrypt + require TLS. Default encryption (KMS for sensitive data); deny non-TLS access.
7. Keep secrets OUT of storage. No credentials in Terraform state/backups in plain buckets
   (→ Secrets page); use a secrets manager + encrypted remote state with locked access.
8. Monitor. Alert on public-access changes, new cross-account grants, and public snapshot shares.
```

---

## 📡 Detection & Logging

```
• Alert on changes to BPA / bucket policy / ACL that grant public or cross-account access.
• Alert on snapshot/AMI share-with-public or share-with-unknown-account events.
• Monitor anonymous / cross-account GetObject and large/unusual read volumes (exfil).
• Flag creation of long-lived presigned/SAS URLs.
• Run Access Analyzer / CIS storage checks continuously; alert on new external access.
```

---

## 🧩 Provider / Platform Notes

```
• AWS — BPA (account + bucket), disable ACLs, EBS/AMI snapshot block-public-access, Access
  Analyzer; watch cross-account bucket policies (survive new-bucket defaults).
• Azure — storage account "allow public blob access" off; use private endpoints; SAS token
  scope/expiry; managed-disk public access controls.
• GCP — uniform bucket-level access; remove allUsers/allAuthenticatedUsers; VPC-SC for
  exfiltration boundaries; image/disk sharing scope.
• Cross-service — website/CDN origins, Terraform state, logs, and backups are storage too —
  test them.
```

---

## 🧪 Build-a-Lab

```
• In your own account: create a bucket with a public/over-broad policy and a benign object;
  demonstrate anonymous read; then apply account BPA + remove the grant and show it closes.
• Create a snapshot, share it public in your lab, show it's discoverable/restorable; then
  enable snapshot block-public-access.
• CloudGoat / flaws.cloud scenarios for guided storage-exposure practice.
```

Authorized accounts only. Prove exposure via listing/benign object/HEAD; never bulk-exfiltrate real data or restore a client's snapshot.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/object-storage-exposure/`](labs/object-storage-exposure/) — clone-and-run (`vulnerable_bucket.py → fixed_bucket.py`), offline, no cloud (offline bucket-policy evaluator).

> **Sandbox account/bucket you own, dummy canary object.** Prove exposure by reading your own planted canary anonymously — never another tenant's data.

**❌ Vulnerable** — a public-readable bucket policy (and/or ACL) on `lab-canary-bucket`:

```json
{ "Version": "2012-10-17", "Statement": [
  { "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::lab-canary-bucket/*" } ] }   // BUG: anyone on the internet can read
```

**🎯 Prove it** — anonymous (unauthenticated) read of your planted canary:

```bash
echo "CANARY-7F3A" > canary.txt && aws s3 cp canary.txt s3://lab-canary-bucket/   # setup (your bucket)
aws s3 cp s3://lab-canary-bucket/canary.txt - --no-sign-request                   # anonymous read
curl -s https://lab-canary-bucket.s3.amazonaws.com/canary.txt                     # => CANARY-7F3A
# EVIDENCE: VERIFIED public read of your own canary. Also check: anonymous LIST, and snapshot/backup exposure.
```

**✅ Fixed** — Block Public Access + least-privilege policy (default-deny public):

```bash
aws s3api put-public-access-block --bucket lab-canary-bucket \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
# re-run the anonymous read → AccessDenied. (S3 BPA is on for NEW buckets since Apr 2023; confirm existing ones.)
```

> Grade by object sensitivity × anonymous reachability. Public-LIST + sensitive objects = Critical; a public static asset bucket may be intended.

---

## ✅ Tester's Checklist

```
[ ] Enumerated buckets/containers unauth (naming/DNS/app refs) + anonymous read test
[ ] Enumerated storage readable/writable from the foothold identity
[ ] Audited bucket policies / ACLs for "*" and cross-account principals (not just BPA)
[ ] Listed public / cross-account-shared snapshots / AMIs / managed-disk / DB snapshots
[ ] Searched for long-lived presigned/SAS URLs in responses/logs/repos
[ ] Checked for Terraform state / backups / .env / DB dumps in readable storage (→ Secrets)
[ ] Proved exposure via listing/benign object (no bulk exfil, no client-snapshot restore)
[ ] Graded EVIDENCE; scored CVSS v4.0 (raise VI/SC if creds/writable/restorable)
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (verify per account)** — S3 Block Public Access + ACLs-disabled on *new* buckets since Apr 2023; existing buckets/cross-account grants unchanged. Confirm the account's actual config.
- **FACT: Likely (class)** — exposed-bucket breaches and public-snapshot data exposure; cite the specific case.
- **FACT: Verified** — Capital One (2019) S3 data read via the SSRF→role chain.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — exposure is proven by access (listing/benign object), not by taking the data; CVSS vector is reasoned per-scenario.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Data from Cloud Storage Object; Exfiltration Over Web Service (map IDs here).
- AWS S3 Block Public Access / EBS snapshot block-public-access / Access Analyzer docs.
- Azure Storage public-access & SAS docs; GCP uniform bucket-level access / VPC-SC docs.
- CIS Benchmarks (storage sections); CSA CCM.
- CloudGoat / flaws.cloud (lab references).
