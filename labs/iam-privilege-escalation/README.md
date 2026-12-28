# Lab: IAM Privilege Escalation (analysis-first)

Backs **[IAM-Privilege-Escalation.md](../../IAM-Privilege-Escalation.md)**. A mini "pmapper" finds an
escalation path: a low-priv `dev` role with `iam:PassRole` + `ec2:RunInstances` can borrow admin. The
fix scopes `PassRole` and the path disappears.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps. **Analysis-first** — proves the path via
> the permission graph, never by escalating.

## Files
| File | Role |
|---|---|
| `vulnerable_policy.py` | ❌ `dev` holds the PassRole+RunInstances combo → escalation path to admin |
| `fixed_policy.py` | ✅ `PassRole` scoped to a least-priv role → no path |

## Run it
```bash
python3 vulnerable_policy.py   # => PRIVESC: PassRole+RunInstances -> reach admin
python3 fixed_policy.py        # => escalation paths found: NONE
```

## The point
Cloud privesc is usually a **combination** of permissions, not one `*`. Prove it the safe way — show
the graph allows it (as `pmapper`/CloudFox do) rather than seizing admin on a live account. The fix is
to remove the escalation primitive: scope `iam:PassRole` to a specific least-privileged role with an
`iam:PassedToService` condition. Grade EVIDENCE as STRONG SIGNAL for a graph-proven path; VERIFIED only
if demonstrated end-to-end in a sandbox you own.
