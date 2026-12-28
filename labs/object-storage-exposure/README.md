# Lab: Object Storage Exposure

Backs **[Object-Storage-Exposure.md](../../Object-Storage-Exposure.md)**. A toy bucket-policy evaluator
shows a public-read policy exposing a canary object to anonymous callers; the fix (Block Public Access
+ least-privilege policy) denies the anonymous read.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps. Canary object `CANARY-7F3A`.

## Files
| File | Role |
|---|---|
| `vulnerable_bucket.py` | ❌ `Principal:"*"` read + BPA off → anonymous GET returns the canary |
| `fixed_bucket.py` | ✅ BPA on + policy scoped to one role → anonymous GET denied |

## Run it
```bash
python3 vulnerable_bucket.py   # => anonymous GET canary.txt -> CANARY-7F3A
python3 fixed_bucket.py        # => anonymous GET -> AccessDenied; app role reads it
```

## The point
Grade by object sensitivity × anonymous reachability. Enforce **Block Public Access** (account + bucket
level — default on for *new* buckets since Apr 2023, so confirm existing ones), scope bucket policies
to specific principals, and don't forget sibling exposures: anonymous LIST and public snapshots/backups.
