# Lab: Public Exposure & Network Misconfiguration

Backs **[Public-Exposure-and-Network-Misconfig.md](../../Public-Exposure-and-Network-Misconfig.md)**. A
security-group + public-sharing evaluator flags sensitive ports open to `0.0.0.0/0` and publicly-shared
snapshots; the fix restricts sources and makes sharing private.

> ⚠️ Lab only. Pure Python 3, no cloud, no network, no deps. Config-analysis evidence (a real test
> would add a benign external TCP connect to confirm reachability).

## Files
| File | Role |
|---|---|
| `vulnerable_exposure.py` | ❌ SSH + Postgres open to `0.0.0.0/0`, public snapshot |
| `fixed_exposure.py` | ✅ ports restricted to bastion/VPC CIDR, snapshot private, only 443 public |

## Run it
```bash
python3 vulnerable_exposure.py   # => EXPOSED tcp/22, tcp/5432 from 0.0.0.0/0; PUBLIC SNAPSHOT
python3 fixed_exposure.py        # => internet-facing sensitive exposures: NONE
```

## The point
In cloud the network is software — exposure is one API call wide. Reachability is the finding: a
`0.0.0.0/0` rule to SSH/RDP/DB/K8s-API or a public snapshot/AMI is a path from the internet to data,
often with no exploit. Default-deny ingress, keep data services private (no public DB endpoints), kill
public sharing, and run continuous posture checks (Config/Security Hub/SCC/Defender + CIS). Prove
reachability benignly (TCP connect/banner) — never exploit the service.
