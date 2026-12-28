#!/usr/bin/env python3
"""
✅ FIXED Kubernetes RBAC — LAB ONLY. The app SA is bound to a namespaced, least-privilege Role (read
one ConfigMap, no secrets, no exec), and the workload runs under a 'restricted' Pod Security Standard
(no privileged / hostPID / hostPath). The same evaluator shows secrets/exec denied and no escape surface.

Run:  python3 fixed_rbac.py
See ../../Kubernetes-RBAC-and-Container-Escape.md.
"""

ROLES = {
    "app-read": {("get", "configmaps")},                 # namespaced, minimal
}
BINDINGS = {"system:serviceaccount:default:app-sa": "app-read"}

POD = {"name": "app", "privileged": False, "hostPID": False, "hostPath": None,
       "runAsNonRoot": True, "seccomp": "RuntimeDefault"}   # restricted PSS

SECRETS = {"lab-canary": "CANARY-7F3A"}


def can_i(subject, verb, resource):
    rules = ROLES.get(BINDINGS.get(subject), set())
    return ("*", "*") in rules or (verb, resource) in rules


def escape_surface(pod):
    return [k for k in ("privileged", "hostPID", "hostPath") if pod.get(k)]


if __name__ == "__main__":
    subj = "system:serviceaccount:default:app-sa"
    print(f"[*] can-i checks for {subj} (least-privilege Role):")
    for verb, res in [("get", "secrets"), ("create", "pods/exec"), ("get", "configmaps")]:
        print(f"    can-i {verb} {res}? {can_i(subj, verb, res)}")
    print(f"    read Secret lab-canary -> {SECRETS['lab-canary'] if can_i(subj,'get','secrets') else 'denied'}")
    print(f"    container-escape surface on pod: {escape_surface(POD) or 'none'}")
    print("\n[=] Secrets + exec denied; no privileged/hostPID/hostPath → no node reach. Least-priv RBAC")
    print("    + restricted Pod Security Standard. Closed.")
