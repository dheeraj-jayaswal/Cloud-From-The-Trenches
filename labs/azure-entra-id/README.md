# Lab: Azure Entra ID Attacks (analysis-first)

Backs **[Azure-Entra-ID-Attacks.md](../../Azure-Entra-ID-Attacks.md)**. An escalation-graph finder
flags an app with over-broad Microsoft Graph permissions + a long-lived secret, and an ordinary user
who can add credentials to a privileged service principal. The fix: least-privilege Graph scopes,
federated identity, and no standing user owners on privileged SPs.

> ⚠️ Lab only. Pure Python 3, no tenant, no network, no deps. **Analysis-first** — evaluates the SP
> graph, never touches a real directory.

## Files
| File | Role |
|---|---|
| `vulnerable_entra.py` | ❌ `Directory.ReadWrite.All` + 24-mo secret + dev owns a privileged SP |
| `fixed_entra.py` | ✅ minimal Graph scope + federated identity + no ordinary-user SP owners |

## Run it
```bash
python3 vulnerable_entra.py   # => over-broad perms, long-lived secret, add-creds-to-privileged-SP edge
python3 fixed_entra.py        # => findings: NONE
```

## The point
The dangerous Entra edge is usually **"who can add credentials to / consent for a privileged service
principal"** plus over-broad admin-consented Graph permissions and long-lived secrets. Surface it with
the graph (AzureHound/roadrecon → BloodHound), prove end-to-end only in your own tenant. Fix: minimal
scoped Graph permissions, workload-identity federation over client secrets, PIM-governed privileged
roles, and alerts on `addPassword`/`addKey` to privileged SPs.
