# Lab: Kubernetes RBAC & Container Escape (analysis-first)

Backs **[Kubernetes-RBAC-and-Container-Escape.md](../../Kubernetes-RBAC-and-Container-Escape.md)**. A
`kubectl auth can-i` evaluator shows a pod's ServiceAccount bound to `cluster-admin` can read Secrets
and exec into pods, while a privileged podSpec gives node reach. The fix: least-privilege Role +
restricted Pod Security Standard.

> ⚠️ Lab only. Pure Python 3, no cluster, no network, no deps. **Analysis-first** — evaluates the RBAC
> graph + podSpec, never touches a real cluster. Canary Secret `CANARY-7F3A`.

## Files
| File | Role |
|---|---|
| `vulnerable_rbac.py` | ❌ app SA → cluster-admin (secrets/exec) + privileged/hostPID/hostPath pod |
| `fixed_rbac.py` | ✅ namespaced least-priv Role + restricted PSS → secrets/exec denied, no escape surface |

## Run it
```bash
python3 vulnerable_rbac.py   # => can-i get secrets? True; reads CANARY-7F3A; escape surface present
python3 fixed_rbac.py        # => secrets/exec denied; escape surface none
```

## The point
The finding is the **reachable capability** (Secrets/exec/node), proven with `auth can-i` + the podSpec —
not a theoretical CVE. Fix: least-privilege namespaced RBAC (no cluster-admin on app SAs, no secrets/
exec verbs), and a `restricted` Pod Security Standard (drop privileged, hostPID/hostNetwork, hostPath;
runAsNonRoot; seccomp RuntimeDefault). Prove end-to-end only in a kind/minikube cluster you own.
