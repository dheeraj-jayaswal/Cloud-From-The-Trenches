# Lab: GCP IAM & Service-Account Abuse (analysis-first)

Backs **[GCP-IAM-and-Service-Account-Abuse.md](../../GCP-IAM-and-Service-Account-Abuse.md)**. An
impersonation-graph finder shows a low-priv user with `roles/iam.serviceAccountTokenCreator` on a
privileged SA can mint tokens as it and inherit `roles/owner`. The fix removes the grant.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps. **Analysis-first** — proves the path via
> the binding graph, never by impersonating.

## Files
| File | Role |
|---|---|
| `vulnerable_bindings.py` | ❌ `dev` has TokenCreator on `admin-sa` → impersonation path to `roles/owner` |
| `fixed_bindings.py` | ✅ grant removed; `dev` keeps a minimal scoped role → no path |

## Run it
```bash
python3 vulnerable_bindings.py   # => IMPERSONATION: mint tokens AS admin-sa -> inherits roles/owner
python3 fixed_bindings.py        # => impersonation paths: NONE
```

## The point
GCP privesc is an **impersonation-graph** problem (`serviceAccountTokenCreator` / `serviceAccountUser` /
`actAs` / `setIamPolicy`). Prove it by analysing the bindings (CloudFox/PurplePanda do this), or by
`gcloud --impersonate-service-account` in a sandbox you own. Fix: grant only the minimal role on the
minimal resource, prefer workload identity over long-lived SA keys, and alert on TokenCreator grants
and SA-key creation.
