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
| [`iam-privilege-escalation/`](iam-privilege-escalation/) | [IAM-Privilege-Escalation.md](../IAM-Privilege-Escalation.md) | Mini pmapper finds a PassRole+RunInstances path to admin; fix scopes PassRole |
| [`object-storage-exposure/`](object-storage-exposure/) | [Object-Storage-Exposure.md](../Object-Storage-Exposure.md) | Public-read bucket policy exposes a canary to anonymous GET; fix = Block Public Access + scoped policy |
| [`secrets-in-cloud/`](secrets-in-cloud/) | [Secrets-In-Cloud.md](../Secrets-In-Cloud.md) | Recover a canary from env/Terraform-state/image layer; fix = secrets-manager reference |
| [`gcp-iam-sa-abuse/`](gcp-iam-sa-abuse/) | [GCP-IAM-and-Service-Account-Abuse.md](../GCP-IAM-and-Service-Account-Abuse.md) | Impersonation-graph finds TokenCreator→owner path; fix removes the grant |
| [`kubernetes-rbac-escape/`](kubernetes-rbac-escape/) | [Kubernetes-RBAC-and-Container-Escape.md](../Kubernetes-RBAC-and-Container-Escape.md) | `auth can-i` shows cluster-admin SA reads Secrets/exec + privileged pod; fix = least-priv RBAC + restricted PSS |
| [`registry-image-supply-chain/`](registry-image-supply-chain/) | [Registry-and-Image-Supply-Chain.md](../Registry-and-Image-Supply-Chain.md) | Secret survives in an image layer + unsigned image deploys; fix = no-layer-secrets + cosign + signature admission |
| [`azure-entra-id/`](azure-entra-id/) | [Azure-Entra-ID-Attacks.md](../Azure-Entra-ID-Attacks.md) | Over-broad Graph perms + add-creds-to-SP edge; fix = least-priv scopes + federation + PIM |
| [`serverless-abuse/`](serverless-abuse/) | [Serverless-Abuse.md](../Serverless-Abuse.md) | Event→shell injection inherits an over-broad execution role; fix = no shell + least-priv role + secret-by-reference |
| [`logging-evasion-persistence/`](logging-evasion-persistence/) | [Logging-Detection-Evasion-and-Persistence.md](../Logging-Detection-Evasion-and-Persistence.md) | Foothold can disable logging (capability) + plant a backdoor surviving rotation; fix = least-priv + central logs + alerts |
| [`cross-surface-chains/`](cross-surface-chains/) | [Cross-Surface-Chains.md](../Cross-Surface-Chains.md) | Walks SSRF→IMDSv1→over-broad role→storage; fix shows any one edge collapses the chain |

### Beyond the Core — deeper offensive topics

| Lab | Page it backs | What you'll do |
|---|---|---|
| [`public-exposure-network/`](public-exposure-network/) | [Public-Exposure-and-Network-Misconfig.md](../Public-Exposure-and-Network-Misconfig.md) | Flag 0.0.0.0/0 sensitive ports + public snapshots; fix = restrict sources + private sharing |
| [`cross-account-trust/`](cross-account-trust/) | [Cross-Account-Trust-and-Organization-Attacks.md](../Cross-Account-Trust-and-Organization-Attacks.md) | Any account assumes a `*`/no-ExternalId role; fix = specific principal + ExternalId |
| [`cicd-oidc-federation/`](cicd-oidc-federation/) | [CICD-OIDC-Federation-to-Cloud.md](../CICD-OIDC-Federation-to-Cloud.md) | Wildcard OIDC `sub` lets any repo/PR mint creds; fix = StringEquals exact repo+ref + pinned aud |
| [`data-services-kms/`](data-services-kms/) | [Data-Services-and-KMS-Abuse.md](../Data-Services-and-KMS-Abuse.md) | Key policy grants `*` decrypt → foreign principal reads the canary; fix = scoped key policy + `kms:ViaService` |
| [`iac-terraform/`](iac-terraform/) | [IaC-and-Terraform-Attacks.md](../IaC-and-Terraform-Attacks.md) | State secret recovered + untrusted module `local-exec`; fix = secret-by-reference + pinned/trusted modules |
| [`cloud-governance-mapping/`](cloud-governance-mapping/) | [Cloud-Governance-and-Compliance-Mapping.md](../Cloud-Governance-and-Compliance-Mapping.md) | Traceability checker maps findings → CIS/NIST-800-53/CCM/SOC2; flags open mandatory controls |

**Every Cloud topic now has its own runnable lab.** Each is offline (pure Python 3, no cloud, no deps), with a `vulnerable_*` → `fixed_*` pair and a README. *(The `ssrf-metadata/` flagship additionally runs a real local mock-IMDS server and needs `flask`+`requests`.)*

## Run every lab at once

```bash
bash labs/run_all.sh      # runs all offline vulnerable_* + fixed_* (32 scripts), PASS/FAIL, non-zero exit on any error
```

A GitHub Actions workflow ([`.github/workflows/labs.yml`](../.github/workflows/labs.yml)) runs the same
harness on every push/PR touching `labs/`, so the samples never bit-rot. Pure Python 3 stdlib — no
deps, no cloud, no network. The server-based `ssrf-metadata/` flagship (marked `.skip_run_all`) is run
manually via its own README/`attack.sh`.

## Optional: real-infra tier (LocalStack)

Two flagship labs include a `localstack_optional.py` that runs the attack/fix against **locally
emulated AWS** via [LocalStack](https://localstack.cloud) instead of the offline stand-in:

- [`object-storage-exposure/localstack_optional.py`](object-storage-exposure/localstack_optional.py) — a real public-read S3 bucket + Block-Public-Access fix
- [`secrets-in-cloud/localstack_optional.py`](secrets-in-cloud/localstack_optional.py) — a real Secrets Manager reference + runtime resolve

```bash
pip install boto3 && localstack start -d      # endpoint http://localhost:4566
python3 labs/object-storage-exposure/localstack_optional.py
```

They use dummy canaries, **skip cleanly if boto3/LocalStack isn't running**, and are **excluded from
`run_all.sh`/CI** (they need LocalStack). No real cloud is ever touched.

## Conventions

- `vulnerable_*` = the bad setup; `fixed_*` = the remediated version.
- Everything is `FAKE-…` / `CANARY-…` — the "stolen" credentials are obviously fake strings.
- Python 3 + Flask for the toy app; standard library for the mock metadata server. No cloud SDK calls.
