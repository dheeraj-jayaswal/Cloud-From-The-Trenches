# Lab: Serverless Abuse

Backs **[Serverless-Abuse.md](../../Serverless-Abuse.md)**. A toy function passes event data into a
shell (command injection) and runs as an over-broad role whose creds sit in env — so a reachable
injection inherits the role's reach. The fix: no shell on untrusted input + least-privilege role +
secret-by-reference.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps. The shell is **simulated** (parsed, never
> executed). Dummy `FAKE-`/`CANARY-7F3A` creds.

## Files
| File | Role |
|---|---|
| `vulnerable_function.py` | ❌ event→shell injection + over-broad role (s3:*/secrets:*) + env creds |
| `fixed_function.py` | ✅ no shell (escaped data) + least-priv role + secret-by-reference |

## Run it
```bash
python3 vulnerable_function.py   # => command_injection: True; inherited_role_reach: s3:*, secrets:*
python3 fixed_function.py        # => command_injection: False; inherited one scoped action only
```

## The point
A function runs **as an IAM identity**, so an injection or SSRF in it inherits that role. Scope the
execution role as if the function were public (because a reachable bug makes it so), never pass
untrusted input into a shell, and inject secrets by reference (not plaintext env). See the
`secrets-in-cloud` lab for the env-secret angle.
