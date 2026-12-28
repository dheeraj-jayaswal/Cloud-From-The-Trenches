# Lab: Data Services & KMS Key-Policy Abuse

Backs **[Data-Services-and-KMS-Abuse.md](../../Data-Services-and-KMS-Abuse.md)**. A KMS key-policy
evaluator shows a key allowing `*` to `kms:Decrypt`, so a principal with no data-service IAM still
decrypts the data — "encrypted at rest" doesn't bind them. The fix scopes the key policy + adds a
`kms:ViaService` condition.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps. Canary `CANARY-7F3A`.

## Files
| File | Role |
|---|---|
| `vulnerable_kms.py` | ❌ key policy grants `*` `kms:Decrypt` → foreign principal decrypts the canary |
| `fixed_kms.py` | ✅ decrypt scoped to the DB app role + `kms:ViaService` → foreign/direct denied |

## Run it
```bash
python3 vulnerable_kms.py   # => foreign principal decrypt -> CANARY-7F3A
python3 fixed_kms.py        # => foreign denied; app role allowed only via RDS
```

## The point
Encryption at rest is only as strong as **who can use the key**. KMS key policy is a *separate*
authorization layer from IAM — a cross-account or `*` `kms:Decrypt` means a principal the data
service denies can still decrypt (exported/replicated) ciphertext. Audit key policies + grants (IAM
Access Analyzer), scope `kms:Decrypt` to the specific role with a `kms:ViaService` condition, and kill
cross-account snapshot/backup/export exfil paths. See `object-storage-exposure` and `secrets-in-cloud`
for adjacent data surfaces.
