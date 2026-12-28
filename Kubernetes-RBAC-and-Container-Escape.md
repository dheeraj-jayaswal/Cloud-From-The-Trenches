# Kubernetes — RBAC, Workload Identity & Container Escape — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Kubernetes RBAC abuse, pod→node/cluster escape, workload-identity→cloud · **MITRE ATT&CK (Containers):** Escape to Host; Valid Accounts; Container Administration Command *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **CIS:** CIS Kubernetes Benchmark (RBAC, Pod Security, kubelet) *(FACT: Verify current version)*
>
> **Severity:** High → Critical — a pod foothold plus a weak RBAC/Pod-Security posture is cluster takeover, and often cloud takeover.
>
> **Real-world impact:** Kubernetes compromise is a two-layer graph — the **cluster** (RBAC + service-account tokens + pod security) and the **cloud** underneath (node IAM + workload identity). The high-impact finding is almost always a chain: pod → service-account token / node metadata → cluster-admin or cloud role.

---

## 🧭 How To Read This Page

**Fundamentals → The Attack Surfaces → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Platform notes → Build-a-Lab → Checklist → FACT summary → References.** Pairs with [Cloud-Metadata-and-SSRF.md](Cloud-Metadata-and-SSRF.md) (pod→metadata) and [IAM-Privilege-Escalation.md](IAM-Privilege-Escalation.md) (workload-identity→cloud).

---

## 🟢 Start Here — Fundamentals

**Kubernetes for a tester, in one picture:**

```
   [ Pod/container ] ──has──► ServiceAccount token (mounted at /var/run/secrets/.../token)
         │                         │ grants cluster API rights per RBAC
         │                         ▼
         │                   [ Kubernetes API server ] ──RBAC──► what you can do in the cluster
         │
         ├──runs on──► [ Node ] ──has──► node cloud identity / IMDS (→ cloud account)
         │
         └──if over-privileged (privileged, hostPID, host mounts)──► ESCAPE to the node
```

**The three ways a pod foothold becomes cluster/cloud compromise:**

```
1. RBAC abuse        The pod's ServiceAccount (or a stolen token) has too many rights:
                     list secrets, create pods, impersonate, exec into pods, or escalate to
                     cluster-admin via dangerous verbs.
2. Container escape  The pod is configured to break the isolation boundary — privileged:true,
                     hostPID/hostNetwork, host filesystem mounts, docker.sock — → run on the NODE.
3. Workload identity The node's cloud identity (IMDS) or the pod's workload identity reaches
                     the CLOUD account (→ metadata + IAM pages).
```

**Why RBAC is the crown jewel:** Kubernetes authorization is RBAC over the API. Certain verbs/resources are *escalation-equivalent*: `secrets:get/list` (read every secret incl. SA tokens), `pods/exec` or `pods/create` (run as any SA, incl. privileged), `escalate`/`bind` on roles, `impersonate`, and control over admission/webhooks. Finding one of these on your SA is often game over.

**Glossary:**

```
ServiceAccount (SA)  A pod's in-cluster identity; its JWT token is mounted into the pod.
RBAC                 Role/ClusterRole + RoleBinding/ClusterRoleBinding = who can do what.
Privileged pod       A container with privileged:true (near-root on the node).
hostPID/hostNetwork/hostPath  Pod specs that break isolation toward the node.
Pod Security (PSA/PSS)  Admission controls restricting dangerous pod specs (baseline/restricted).
Workload identity    Binding a K8s SA to a cloud identity (IRSA/EKS, GKE WI, AKS WI).
kubelet / API server The node agent and the cluster control-plane API.
```

---

## 📖 The Attack Surfaces (the catalogue)

```
RBAC / tokens:
  • secrets get/list → read all secrets (incl. other SAs' tokens → impersonate them).
  • pods/exec, pods/create, pods/attach → run as any SA / a privileged pod.
  • create/modify RoleBindings, 'escalate'/'bind' verbs → grant yourself more.
  • impersonate (users/groups/SAs) → act as cluster-admin.
  • control over MutatingWebhook/ValidatingWebhook, CRDs, or admission → cluster takeover.
  • mounted SA token with cluster-wide rights (default-mounted even when unused).

Escape / node:
  • privileged:true, CAP_SYS_ADMIN → mount host FS / break out.
  • hostPID/hostNetwork/hostIPC → node process/network access.
  • hostPath mounts (/, /var/run/docker.sock, kubelet dirs) → node/cluster control.
  • exposed/anonymous kubelet API (:10250) → exec on pods.
  • runtime/kernel CVEs enabling escape (version-dependent — verify).

Cloud bridge:
  • node IMDS reachable from pod → node cloud role (→ metadata page).
  • workload identity (IRSA/GKE WI/AKS WI) over-scoped → cloud account.

Exposure:
  • API server / etcd / dashboard exposed or anonymous-auth enabled.
```

---

## 🔍 Phase 1 — Enumerate the Cluster

```
1. From the pod: is a SA token mounted? (/var/run/secrets/kubernetes.io/serviceaccount/token)
   What can it do? `kubectl auth can-i --list` (or raw API with the token).
2. Pod spec: privileged? hostPID/hostNetwork/hostPath? capabilities? docker.sock mounted?
3. Node reachability: can the pod reach the cloud metadata endpoint (→ metadata page)? the
   kubelet (:10250)? the API server?
4. Secrets: can the SA get/list secrets (→ other SA tokens, app creds)?
5. Workload identity: is the SA mapped to a cloud role (IRSA/GKE WI/AKS WI)? how scoped?
6. Cluster exposure: API server auth mode, anonymous-auth, dashboard, etcd exposure.
7. Pod Security: is PSA/PSS enforced (baseline/restricted) or is anything allowed?
```

---

## 🧪 Phase 2 — Proving It Safely

```
• RBAC edge: `kubectl auth can-i --list` showing a dangerous verb (secrets/list, pods/create,
  impersonate, escalate) → EVIDENCE: VERIFIED-by-analysis. Often enough; don't mutate.
• Secret read (benign): read ONE SA token/secret you're (over-)permitted to, confirm shape,
  redact → VERIFIED over-broad RBAC. Don't harvest all.
• Escape (lab / ROE): in a lab, from a privileged/hostPath pod, demonstrate reading a node
  file (e.g. /host/etc/hostname via a mount) → VERIFIED escape primitive. On a client,
  demonstrate the dangerous spec exists rather than fully breaking out of production.
• Workload identity → cloud: show the pod can obtain the node/workload cloud token (benign
  field) → VERIFIED bridge (→ metadata page). Don't wield cloud creds beyond ROE.
```

> Prefer `auth can-i`/spec analysis as evidence. Creating privileged pods, breaking to the node, or minting cloud creds on a production cluster is real impact — ROE-gated, minimal, reversible, and ideally shown in a lab.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — SA token with secrets:list → all secrets → impersonate → cluster-admin
  Read every secret (incl. privileged SA tokens) → use a powerful token → own the cluster.

Chain B — Privileged/hostPath pod → node → cluster
  Break to the node → read kubelet creds / other pods' secrets / etcd → cluster-admin.

Chain C — Pod → node IMDS → cloud role (→ metadata + IAM pages)
  Reach 169.254.169.254 from the pod → node's cloud identity → cloud account; escalate.

Chain D — Over-scoped workload identity → cloud
  The SA's bound cloud role (IRSA/GKE WI) is over-privileged → cloud compromise directly.

Chain E — pods/create or webhook control → run privileged / intercept
  Create a privileged pod or a malicious admission webhook → cluster takeover + persistence.

Chain F — Exposed kubelet/dashboard/etcd → direct compromise
  Anonymous kubelet exec or an open dashboard/etcd → cluster control.
```

---

## 🌍 Real-World Incidents

```
RBAC-misconfig & default-mounted-token abuse (recurring class)
  Over-permissive RBAC (secrets/list, cluster-admin bindings) and default-mounted SA tokens
  are staple cluster-compromise paths. FACT: Likely as a class — cite the specific report.

Privileged-pod / hostPath escapes
  Well-documented escape primitives via privileged:true, docker.sock, and host mounts.
  FACT: Likely as a class — cite the specific technique write-up.

Runtime/kernel escape CVEs
  Container-escape CVEs appear periodically (runtime/kernel). FACT: version-dependent — pull
  the specific CVE from its primary source; don't assert IDs from memory.
```

> Cluster security is mostly a config/RBAC class; cite specific write-ups/CVEs from primary sources — don't invent CVE/ATT&CK IDs.

---

## 🧰 Tooling & Automation

```
• kubectl auth can-i --list — the fastest RBAC-edge enumerator from a token.
• kube-hunter — cluster attack-surface discovery (exposed components).
• rbac-police / rbac-tool / KubiScan — find dangerous RBAC (escalation-equivalent verbs,
  risky bindings, powerful tokens).
• Peirates — in-pod post-exploitation (token abuse, escape primitives) — lab/ROE.
• kube-bench — CIS Kubernetes Benchmark checks (config baseline).
• Standard cloud tooling for the workload-identity→cloud leg (→ metadata/IAM pages).
```

> Version-aware: record cluster + tool versions (escape primitives and admission defaults change across K8s versions). Prefer read-only enumeration; run escape/post-ex tooling in a lab or strictly under ROE.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain A** (pod SA token with `secrets:list` cluster-wide → all secrets → cluster-admin):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N        remote (cluster API) once you have the token / a pod foothold.
  AC:L / AT:P low complexity; Present precondition = a pod foothold / usable token.
  PR:L        requires the initial pod/token foothold.
  UI:N        no victim interaction.
  VC/VI/VA:H  cluster-admin → full read/write/destroy of the cluster.
  SC/SI/SA:H  subsequent systems = all workloads + the cloud account via node/workload identity.
```

> EVIDENCE: reasoned, not official. A can-i-shown edge is STRONG SIGNAL; an executed+reverted step is VERIFIED. Enforced restricted Pod Security + least-priv RBAC + `automountServiceAccountToken:false` + blocked pod→metadata drops this sharply. Score the real posture.

---

## 🛡️ Remediation

```
1. Least-privilege RBAC. No cluster-admin bindings for workloads; avoid secrets:list,
   pods/exec, pods/create, impersonate, escalate/bind unless truly required; audit with
   rbac-police/KubiScan.
2. Don't mount tokens you don't use. automountServiceAccountToken:false by default; dedicated
   least-priv SAs per workload; use short-lived projected tokens.
3. Enforce Pod Security (restricted). Block privileged, hostPID/hostNetwork/hostIPC, hostPath,
   added caps, docker.sock mounts via Pod Security Admission / an admission policy (OPA/Kyverno).
4. Cut the cloud bridge. Block pod egress to 169.254.169.254 (NetworkPolicy); scope workload
   identity (IRSA/GKE WI/AKS WI) to least privilege; don't give pods node-role creds.
5. Lock the control plane. Disable anonymous-auth; secure/disable the dashboard; protect etcd
   (encryption + access); restrict kubelet (:10250) auth.
6. Patch runtime/kernel for escape CVEs; keep nodes updated.
7. Network segmentation. Default-deny NetworkPolicies between namespaces/workloads.
8. Audit + detect. Enable API audit logging; alert on the dangerous actions below.
```

---

## 📡 Detection & Logging

```
• API audit: alert on secrets list/get bursts, pods/exec, pods/create (privileged),
  RoleBinding/ClusterRoleBinding changes, impersonation, webhook/CRD changes.
• Alert on pod traffic to 169.254.169.254 (node metadata) and to the kubelet/API from pods.
• Flag creation of privileged / hostPath / hostNetwork pods.
• Monitor workload-identity cloud-token requests and anomalous cloud API use from the cluster.
• kube-bench / policy drift alerts for Pod Security and RBAC posture.
```

---

## 🧩 Platform Notes

```
• EKS — IRSA / EKS Pod Identity binds SAs to IAM roles; check scope; block pod→IMDS; IMDSv2 +
  hop-limit on nodes.
• GKE — Workload Identity binds KSA↔GSA; check binding scope; metadata concealment / Workload
  Identity reduces node-SA exposure.
• AKS — Workload Identity (Entra); check federated-credential scope; managed-identity exposure.
• Self-managed — you own kubelet/etcd/API hardening entirely; CIS kube-bench is the baseline.
```

---

## 🧪 Build-a-Lab

```
• Spin up a kind/minikube cluster; deploy a pod with an over-permissive SA (secrets:list);
  show `auth can-i` + reading a secret; then scope RBAC + automountServiceAccountToken:false.
• Deploy a privileged/hostPath pod; demonstrate reading a node file; then enforce restricted
  Pod Security and show it's blocked.
• Deliberately-vulnerable clusters: kube-hunter targets, KubeGoat, Bust-a-Kube.
```

Authorized clusters only; prefer analysis evidence; run escape/post-ex in a lab or strictly ROE-gated; don't break production.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/kubernetes-rbac-escape/`](labs/kubernetes-rbac-escape/) — clone-and-run (`vulnerable_rbac.py → fixed_rbac.py`), offline, no cloud (analysis-first, no cluster).

> **Your own test cluster (kind/minikube).** Prove the RBAC/escape path; use `auth can-i` to show capability without wrecking the cluster.

**❌ Vulnerable** — a ServiceAccount bound to an over-broad Role (secrets read + exec), on a privileged pod:

```yaml
kind: ClusterRoleBinding        # BUG: app SA bound to cluster-admin-ish power
roleRef: { kind: ClusterRole, name: cluster-admin }
subjects: [{ kind: ServiceAccount, name: app-sa, namespace: default }]
```

**🎯 Prove it** — from the pod's SA, enumerate what it can do, then read a canary secret:

```bash
kubectl auth can-i --list --as=system:serviceaccount:default:app-sa   # => secrets *, pods/exec, etc.
kubectl auth can-i get secrets --as=system:serviceaccount:default:app-sa    # yes  (capability shown safely)
kubectl get secret lab-canary -o jsonpath='{.data.token}' | base64 -d      # => CANARY-7F3A
# escape check (your node): privileged:true / hostPID / hostPath mounts → node reachable. EVIDENCE: VERIFIED.
```

**✅ Fixed** — least-privilege RBAC + a restricted pod security standard:

```yaml
kind: Role                       # namespaced, minimal verbs/resources
rules: [{ apiGroups: [""], resources: ["configmaps"], verbs: ["get"] }]   # no secrets, no exec
# Pod Security 'restricted': drop privileged, hostPID/hostNetwork, hostPath; runAsNonRoot; seccomp RuntimeDefault.
```

> The finding is the *reachable* capability (secrets/exec/node), proven with `auth can-i` + a canary read — not a theoretical CVE.

---

## ✅ Tester's Checklist

```
[ ] Checked for a mounted SA token and its rights (kubectl auth can-i --list)
[ ] Flagged escalation-equivalent verbs (secrets:list, pods/exec|create, impersonate, escalate/bind, webhooks)
[ ] Reviewed pod spec (privileged, hostPID/Network/IPC, hostPath, caps, docker.sock)
[ ] Tested pod→node metadata reachability (→ metadata page) and kubelet/API exposure
[ ] Checked workload-identity binding scope (IRSA/GKE WI/AKS WI) (→ IAM page)
[ ] Checked control-plane exposure (anonymous-auth, dashboard, etcd)
[ ] Checked Pod Security enforcement (restricted) and NetworkPolicies
[ ] Proved edges by analysis; any escape/mutation minimal, ROE-gated, reverted/lab
[ ] Graded EVIDENCE; scored CVSS v4.0 on the real RBAC/PodSecurity/identity posture
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — RBAC over-permission, default-mounted tokens, privileged/hostPath escapes as primary cluster-compromise paths; cite the specific write-up.
- **FACT: version-dependent** — container-escape runtime/kernel CVEs and Pod Security/admission defaults change across K8s versions; pull specifics from primary sources.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — `auth can-i` edge = STRONG SIGNAL; executed+reverted = VERIFIED. CVSS vector is reasoned per-scenario.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK Containers matrix — Escape to Host; Valid Accounts; Container Administration Command (map IDs).
- CIS Kubernetes Benchmark (current version) / kube-bench.
- EKS IRSA / EKS Pod Identity; GKE Workload Identity; AKS Workload Identity docs.
- rbac-police / KubiScan / Peirates / kube-hunter documentation.
- KubeGoat / Bust-a-Kube (lab references).
