#!/usr/bin/env python3
"""
❌ VULNERABLE Kubernetes RBAC — LAB ONLY. Pure Python 3, no cluster, no network, no deps.

K8s RBAC & CONTAINER ESCAPE. A deterministic `kubectl auth can-i` evaluator over a toy RBAC model.
A pod's ServiceAccount is bound to an over-broad ClusterRole (secrets read + pods/exec), so from the
pod you can read any Secret and exec into pods — plus a privileged podSpec enables node reach.

Analysis-first: we evaluate the RBAC graph, we don't touch a real cluster. See
../../Kubernetes-RBAC-and-Container-Escape.md.  Run:  python3 vulnerable_rbac.py
"""

# rolebinding: subject -> clusterrole ; clusterrole -> allowed (verb, resource)
CLUSTERROLES = {
    "cluster-admin": {("*", "*")},                       # the over-broad role (BUG when bound to an app SA)
}
BINDINGS = {"system:serviceaccount:default:app-sa": "cluster-admin"}   # BUG: app SA bound to admin

# pod security of the workload
POD = {"name": "app", "privileged": True, "hostPID": True, "hostPath": "/"}   # BUG: escape-enabling

SECRETS = {"lab-canary": "CANARY-7F3A"}


def can_i(subject, verb, resource):
    role = BINDINGS.get(subject)
    if not role:
        return False
    rules = CLUSTERROLES.get(role, set())
    return ("*", "*") in rules or (verb, resource) in rules


def escape_surface(pod):
    return [k for k in ("privileged", "hostPID", "hostPath") if pod.get(k)]


if __name__ == "__main__":
    subj = "system:serviceaccount:default:app-sa"
    print(f"[*] can-i checks for {subj}:")
    for verb, res in [("get", "secrets"), ("create", "pods/exec"), ("delete", "nodes")]:
        print(f"    can-i {verb} {res}? {can_i(subj, verb, res)}")
    print(f"    read Secret lab-canary -> {SECRETS['lab-canary'] if can_i(subj,'get','secrets') else 'denied'}")
    print(f"    container-escape surface on pod: {escape_surface(POD)}")
    print("\n[=] EVIDENCE: STRONG SIGNAL (lab) — app SA has cluster-admin (secrets/exec) + a privileged")
    print("    pod spec (node reach). Proven via RBAC graph + podSpec; VERIFIED needs a kind/minikube demo.")
