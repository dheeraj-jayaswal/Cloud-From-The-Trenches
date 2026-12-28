# Lab: Cross-Account Trust & Organization Attacks

Backs **[Cross-Account-Trust-and-Organization-Attacks.md](../../Cross-Account-Trust-and-Organization-Attacks.md)**.
A trust-policy evaluator shows a role any account can assume (Principal `*`, no `ExternalId`) — the
confused deputy. The fix names a specific account and requires an `ExternalId`.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps. Analysis of the policy document (a real
> demo assumes the role from an account you own).

## Files
| File | Role |
|---|---|
| `vulnerable_trust.py` | ❌ Principal `*` + no `ExternalId` → any (attacker) account assumes a powerful role |
| `fixed_trust.py` | ✅ specific trusted account + required `ExternalId` → attacker denied, confused deputy closed |

## Run it
```bash
python3 vulnerable_trust.py   # => attacker account 999999999999 assume allowed? True
python3 fixed_trust.py        # => attacker denied; trusted account denied without the ExternalId
```

## The point
Account boundaries only contain an attacker if the **trust** between accounts is tight. Trust specific
principals (never `*`), **always use `ExternalId` for third-party roles** (the confused-deputy fix),
lock cross-account resource-based policies (S3/KMS/Lambda/…), and protect the **management account** +
org-wide roles (reaching it = organization game over). Grade a finding by *where the edge lands* —
cross-account read vs management-account takeover. Analyse with pmapper/CloudFox + IAM Access Analyzer.
