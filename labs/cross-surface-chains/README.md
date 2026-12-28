# Lab: Cross-Surface Chains (app → cloud → account)

Backs **[Cross-Surface-Chains.md](../../Cross-Surface-Chains.md)**. Walks the Capital One shape in one
process — SSRF → IMDSv1 → over-broad instance role → storage canary — then shows that breaking **any
one edge** collapses the whole chain.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps (self-contained, so it runs in CI). Fake
> `FAKE-`/`CANARY-7F3A` creds and data.

## Files
| File | Role |
|---|---|
| `vulnerable_chain.py` | ❌ every edge open: SSRF→metadata→over-broad role→read storage canary |
| `fixed_chain.py` | ✅ shows fix-SSRF / enforce-IMDSv2 / scope-role each independently break the chain |

## Run it
```bash
python3 vulnerable_chain.py   # => all hops execute; reads CANARY-7F3A
python3 fixed_chain.py        # => each single control breaks the chain at a different hop
```

## The point
The device/app is just hop 1 — the prize is the account behind it. Prove each hop with its own page's
safe method, **grade the chain by its weakest *executed* link**, and stop at demonstrated control.
The highest-leverage remediation is the **one edge that collapses the most chains** (usually
least-privilege instance roles + enforced IMDSv2 + an SSRF fix). This dedicated lab complements the
network-level `ssrf-metadata/` flagship (which runs a real local mock-IMDS server).
