# 🧪 Labs — Cloud-From-The-Trenches

Deliberately-vulnerable, **self-contained dummy samples** that back the field notes. Each lab pairs a
*vulnerable* setup with the *steps to prove it* and the *fix*, so the theory on each page has something
you can actually run, break, and repair.

> ⚠️ **Lab use only — nothing touches a real cloud.** These samples run **entirely locally** (a mock
> metadata server, a toy app, dummy IAM policy JSON). They emit **fake credentials and canaries**, never
> real keys, and never call AWS/Azure/GCP. Don't point them at a real account, and only run the
> remediation ideas against cloud you own or are authorized to test.

## Why local-only

Real cloud labs provision billable, sometimes destructive resources and risk hitting shared
infrastructure. These samples reproduce the *shape* of the attack (SSRF reaching a metadata endpoint,
an over-broad IAM policy) with a **local mock**, so you can see the mechanics safely and for free. When
you're ready for real-infra practice, the pages point you at CloudGoat and the provider sandboxes.

## Index

| Lab | Page it backs | What you'll do |
|---|---|---|
| [`ssrf-metadata/`](ssrf-metadata/) | [Cloud-Metadata-and-SSRF.md](../Cloud-Metadata-and-SSRF.md) | Run a toy SSRF app + mock IMDS, steal *fake* role creds, then apply the IMDSv2/egress-block fix |

*(More labs land as the hands-on rollout continues — one flagship lab per attack surface.)*

## Conventions

- `vulnerable_*` = the bad setup; `fixed_*` = the remediated version.
- Everything is `FAKE-…` / `CANARY-…` — the "stolen" credentials are obviously fake strings.
- Python 3 + Flask for the toy app; standard library for the mock metadata server. No cloud SDK calls.
