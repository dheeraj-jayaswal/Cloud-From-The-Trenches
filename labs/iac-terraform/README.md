# Lab: IaC & Terraform Attacks

Backs **[IaC-and-Terraform-Attacks.md](../../IaC-and-Terraform-Attacks.md)**. Scans a toy Terraform
state for a plaintext secret and flags an untrusted, unpinned module carrying a `local-exec`
provisioner (code execution on apply). The fix: secret-by-reference + encrypted/locked backend +
pinned/trusted module + no provisioner.

> ⚠️ Lab only. Pure Python 3, no Terraform, no cloud, no deps. Canary `CANARY-7F3A`.

## Files
| File | Role |
|---|---|
| `vulnerable_iac.py` | ❌ secret in tfstate + untrusted/unpinned module with a `local-exec` |
| `fixed_iac.py` | ✅ secrets-manager reference + encrypted/locked backend + pinned/trusted module, no local-exec |

## Run it
```bash
python3 vulnerable_iac.py   # => STATE secret CANARY-7F3A; untrusted module + local-exec flagged
python3 fixed_iac.py        # => no state secret; module clean
```

## The point
IaC is both a **secret store** (state files notoriously hold plaintext secrets) and an **execution
engine** (modules/providers/provisioners run code during `plan`/`apply` with the pipeline's cloud
creds). Protect state (encrypted/locked/private backend, secrets by reference, never in git), pin +
checksum-verify the module/provider supply chain, avoid `local-exec` (never with untrusted input),
and least-privilege the apply credentials. Scan with tfsec/Checkov/Terrascan in CI. The pipeline
itself is the `CICD-Goat-Vapt-Writeup` repo's domain.
