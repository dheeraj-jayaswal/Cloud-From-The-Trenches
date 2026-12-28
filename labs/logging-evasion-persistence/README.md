# Lab: Logging, Detection Evasion & Persistence

Backs **[Logging-Detection-Evasion-and-Persistence.md](../../Logging-Detection-Evasion-and-Persistence.md)**.
Shows a foothold that *can* disable logging (capability, checked — not used) and plant a reversible
backdoor identity that survives credential rotation undetected. The fix: least-priv + centralised
logging + HIGH-SEV alerts on logging/identity changes.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps. Evasion is proven as a **permission**
> (never by disabling real logging); persistence is a **reversible, clearly-labelled** artifact.

## Files
| File | Role |
|---|---|
| `vulnerable_account.py` | ❌ foothold can StopLogging/DeleteTrail (no alert) + create a backdoor that survives rotation |
| `fixed_account.py` | ✅ dangerous actions removed + alerts on logging/identity/key/trust changes |

## Run it
```bash
python3 vulnerable_account.py   # => can StopLogging? True; backdoor created, unalerted, survives rotation
python3 fixed_account.py        # => can't StopLogging; backdoor creation alerted (not created)
```

## The point
Prove **evasion as a capability** (`simulate-principal-policy` / permission analysis — never destroy a
client's audit trail to "prove" it) and **persistence as a reversible labelled artifact you delete**
(`zz-…-DELETE-ME`). Fix: org-wide multi-region logging to a separate locked account, remove
StopLogging/DeleteTrail from app roles, and HIGH-SEV alert on logging changes + new users/keys/trusts/
federation/SP-cred-adds. On incident, **eviction ≠ rotation** — hunt and remove backdoors, not just
the known-compromised credential.
