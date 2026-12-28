# Lab: CI/CD → Cloud OIDC Federation Abuse

Backs **[CICD-OIDC-Federation-to-Cloud.md](../../CICD-OIDC-Federation-to-Cloud.md)**. An OIDC
trust-condition evaluator shows a cloud role trusting a wildcard `sub` (`repo:myorg/*:*`) accepting
tokens from any org repo — and even pull requests — so unintended workflows mint cloud credentials.
The fix pins issuer + audience + the exact repo/ref.

> ⚠️ Lab only. Pure Python 3, no cloud, no CI, no deps. Analysis of the trust condition (a real demo
> assumes the role from a 2nd repo you own and prints `GetCallerIdentity`).

## Files
| File | Role |
|---|---|
| `vulnerable_oidc.py` | ❌ `StringLike repo:myorg/*:*` → any org repo + PRs accepted |
| `fixed_oidc.py` | ✅ `StringEquals` on exact repo+ref + pinned `aud` → others denied |

## Run it
```bash
python3 vulnerable_oidc.py   # => attacker-repo and pull_request tokens ALLOWED
python3 fixed_oidc.py        # => only main of myorg/app allowed; other repos/branches/PRs/aud denied
```

## The point
OIDC federation swaps a stored CI secret for **trust in a token's claims** — so security = how tightly
the cloud role pins them. Pin the issuer, pin the audience (`sts.amazonaws.com`), and match `sub` with
**StringEquals** to the exact `repo:ORG/REPO:ref:refs/heads/main` (or `:environment:prod`) — never a
`StringLike` wildcard, never org-wide, and don't trust `pull_request` context for privileged roles.
Least-privilege the role per environment so a dev/PR workflow can't touch prod. Same discipline on GCP
Workload Identity Federation and Azure federated credentials.
