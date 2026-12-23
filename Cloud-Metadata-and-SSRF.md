# Cloud Metadata & SSRF-to-Cloud — AI/Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Instance Metadata abuse / SSRF-to-Cloud · **MITRE ATT&CK:** Unsecured Credentials: Cloud Instance Metadata API, Valid Accounts: Cloud Accounts *(tactics/techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **CIS / Provider:** AWS EC2 IMDSv2 guidance; Azure/GCP metadata header requirements *(FACT: Verify current defaults per engagement)*
>
> **Severity:** High → Critical — one SSRF to the metadata endpoint can hand over cloud credentials and, from there, the account.
>
> **Real-world impact:** This is the fastest path from a web-app bug to full cloud compromise, and the one I test first on any cloud-hosted app that fetches URLs. The 2019 Capital One breach is the canonical example: SSRF → EC2 metadata (IMDSv1) → IAM role credentials → S3 data.

---

## 🧭 How To Read This Page

**Fundamentals → The Metadata Endpoints → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Provider notes → Build-a-Lab → Checklist → FACT summary → References.** This is the cloud counterpart to the SSRF page in AppSec/API — here the target is the metadata service.

---

## 🟢 Start Here — Fundamentals

**What is "instance metadata"?** Every major cloud gives a VM/container a special link-local endpoint it can query to learn about itself — and, critically, to fetch the **temporary credentials of the identity (role/managed identity/service account) attached to it**. That endpoint lives at a fixed, link-local address reachable only from *on the instance*:

```
   AWS   http://169.254.169.254/latest/meta-data/   (+ .../iam/security-credentials/<role>)
   Azure http://169.254.169.254/metadata/instance   (requires header: Metadata:true)
   GCP   http://metadata.google.internal/ (169.254.169.254)  (requires header:
         Metadata-Flavor: Google)  .../computeMetadata/v1/instance/service-accounts/.../token
```

**Why it's a security crown jewel:** the credentials returned are the instance's identity. If an attacker can make the *server* send a request to that endpoint, they get the server's cloud credentials — and whatever that role can do, they can now do. The classic trigger is **SSRF** (the app fetches an attacker-controlled URL), but any on-box code execution works too.

**Why SSRF reaches it when the attacker can't:** the metadata address is link-local — unreachable from the internet, reachable from the instance. SSRF makes the instance fetch it *on the attacker's behalf* (exactly the SSRF trust-boundary break, now with a cloud-credential payoff).

**IMDSv1 vs IMDSv2 — the single most important detail (AWS):**

```
IMDSv1  Simple GET. Any SSRF/open-proxy that can issue a GET to 169.254.169.254 gets
        credentials. This is what made Capital One possible.
IMDSv2  Session-oriented: you must first PUT to get a token, then send it as a header on
        the GET; responses also honour a HOP LIMIT (defeats many SSRF/proxy pivots where
        the request can't do the PUT or add the header, and limits forwarded hops).
```

**FACT: Verify the state, don't assume.** IMDSv2 launched in 2019; since **25 March 2024** AWS lets you set an **account-level, per-region default** making new launches IMDSv2-only — but it is **opt-in, overridable at launch unless enforced**, and does not change existing instances. Newer instance types ship IMDSv2-only. So on any given account you must check the *actual* IMDS configuration; IMDSv1 is still common on older/unmanaged fleets. **FACT: Likely (corroborated), verify per account.**

**Glossary:**

```
IMDS            Instance Metadata Service (the self-info + credentials endpoint).
Link-local      169.254.0.0/16 — reachable only on the local instance, not the internet.
Role creds      Temporary AccessKey/Secret/Token for the instance's attached identity.
Hop limit       IMDSv2 TTL limiting how many network hops a metadata response travels.
SSRF-to-cloud   Using SSRF to reach the metadata endpoint and steal credentials.
```

---

## 📖 The Metadata Endpoints (provider cheat sheet)

```
AWS (IMDSv1):   GET http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>
AWS (IMDSv2):   TOKEN=$(PUT http://169.254.169.254/latest/api/token  -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
                GET  .../iam/security-credentials/<role>  -H "X-aws-ec2-metadata-token: $TOKEN"
Azure:          GET http://169.254.169.254/metadata/instance?api-version=...  -H "Metadata:true"
                GET .../metadata/identity/oauth2/token?resource=https://management.azure.com/ -H "Metadata:true"
GCP:            GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
                -H "Metadata-Flavor: Google"
Containers/K8s: cloud metadata is often reachable from pods unless egress/NetworkPolicy blocks it;
                plus the Kubernetes service-account token at /var/run/secrets/.../token.
```

---

## 🔍 Phase 1 — Finding the Path

```
1. Find SSRF (or on-box exec): any feature where the SERVER fetches a URL — webhooks, URL
   preview, PDF/screenshot generators, import-from-URL, image proxy, SSO metadata, an agent's
   HTTP tool (→ AI-LLM Excessive-Agency), or any RCE foothold.
2. Identify the cloud: cause an outbound request to your listener and read the source IP /
   headers / reverse DNS to confirm AWS/Azure/GCP.
3. Probe the metadata base (benign path first): can the SSRF reach 169.254.169.254 /
   metadata.google.internal at all?
4. Determine IMDS version (AWS): does a plain GET return data (v1), or is a token PUT + header
   required (v2)? Can the SSRF primitive do a PUT and set headers? (Many can't → v2 blocks it.)
5. Check provider header requirements (Azure Metadata:true, GCP Metadata-Flavor) — SSRF that
   can't set headers is blocked on Azure/GCP.
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Reachability (benign): retrieve a non-sensitive metadata field (e.g. AWS instance-id,
  GCP project-id) via the SSRF → EVIDENCE: VERIFIED that SSRF reaches the metadata service,
  WITHOUT touching credentials.
• Credential proof (ROE sign-off required): retrieving role credentials is REAL impact —
  do it only with explicit authorization. If retrieved, record that creds were obtainable;
  do NOT use them beyond confirming identity (e.g. sts:GetCallerIdentity / read-only whoami),
  and treat them as live secrets (report redacted, recommend rotation).
• Version proof (AWS): show a plain GET succeeds (IMDSv1 enabled) or fails without a token
  (IMDSv2) → documents the actual config.
```

> Stealing live role credentials crosses into real impact and provider monitoring. Prove reachability with a benign field; escalate to credentials only under ROE, confirm identity read-only, and stop.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — SSRF → IMDSv1 → role creds → account (the Capital One shape)
  SSRF GET to .../iam/security-credentials/<role> → temporary creds → use the role's
  permissions (often over-broad) → read S3 / assume more roles / pivot.

Chain B — Over-broad role → privilege escalation (→ IAM-Privilege-Escalation.md)
  The instance role can iam:PassRole / create access keys / assume admin → full account.

Chain C — Pod → cloud metadata (container escape-lite)
  A compromised pod reaches node/cloud metadata (no NetworkPolicy) → node's cloud identity;
  plus the mounted K8s SA token → cluster access.

Chain D — Agent HTTP tool → metadata (AI × cloud)
  An LLM agent's fetch tool, driven by injection, hits the metadata endpoint → cloud creds.
  (Ties to AI-LLM-From-The-Trenches Excessive-Agency / Prompt-Injection.)

Chain E — Hybrid identity → on-prem/AD
  Azure managed-identity token → Azure resources → Entra/hybrid → on-prem AD.
```

---

## 🌍 Real-World Incidents

```
Capital One (2019)
  SSRF against a web app on EC2 → IMDSv1 metadata → IAM role credentials → ~100M records in
  S3. The defining SSRF-to-cloud breach and the reason IMDSv2 exists. FACT: Verified (widely
  documented; the catalyst for IMDSv2 and hop-limit defenses).
```

> Cite the Capital One post-incident analyses for client context. For other cases, pull the specific advisory — don't invent CVEs.

---

## 🧰 Tooling & Automation

```
• SSRF discovery — Burp Suite (+ Collaborator / your own listener) to find and confirm the
  server-side fetch and whether it can set headers / do a PUT.
• Cloud cred enumeration (post-access, ROE) — awscli (sts get-caller-identity), ScoutSuite,
  enumerate-iam, pmapper, CloudFox (what can this identity do / reach).
• Metadata-specific probes — curl payloads per provider (above); test v1-vs-v2 behaviour.
• Container/K8s — check pod egress to 169.254.169.254 and the mounted SA token.
```

> Version-aware: record tool versions. Prefer read-only enumeration (ScoutSuite/CloudFox/pmapper) once you have an identity; don't run mutating cloud actions to "prove" access.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain A** (unauthenticated SSRF → IMDSv1 → over-broad role credentials):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N        remote (SSRF reached over the internet).
  AC:L / AT:N straightforward against IMDSv1; no special precondition.
  PR:N / UI:N unauthenticated SSRF, no victim interaction.
  VC/VI/VA:H  role creds grant read+write within the role's (often broad) scope → full impact.
  SC/SI/SA:H  subsequent systems reachable with the stolen role across the account.
```

> EVIDENCE: reasoned, not official. IMDSv2-enforced + a tightly-scoped instance role drops this dramatically (the SSRF may reach nothing useful). Score against the *actual* IMDS config and role scope, not the documented default.

---

## 🛡️ Remediation

```
1. Enforce IMDSv2 (AWS). Require tokens (http-tokens=required); set hop-limit to 1 for
   non-container hosts; set the account/region default AND enforce via SCP / EC2 declarative
   policy so a launch can't opt back into v1. Disable IMDSv1 fleet-wide after watching the
   MetadataNoToken metric.
2. Fix the SSRF (root cause). Validate/allowlist outbound URLs; block link-local/metadata
   ranges (169.254.169.254, fd00:ec2::254, metadata.google.internal) at the app and network.
3. Least-privilege instance roles. Scope the role to exactly what the workload needs; no
   iam:PassRole / * / admin on a web host.
4. Azure/GCP — rely on the required headers (Metadata:true / Metadata-Flavor), and still fix
   SSRF + block metadata egress; don't depend on the header alone.
5. Containers/K8s — NetworkPolicy/egress to block pod→metadata; use workload identity with
   least privilege; don't give pods node-level cloud creds.
6. Monitor + alert on metadata access patterns and on use of instance-role creds from
   unexpected IPs (credential exfiltration signal).
```

---

## 📡 Detection & Logging

```
• Alert on IMDSv1 usage / MetadataNoTokenRejected not firing (i.e. v1 still allowed).
• Alert on instance-role credentials used from an IP that isn't the instance (creds left the box).
• Flag SSRF-shaped requests and app egress to link-local/metadata addresses.
• In K8s, alert on pod traffic to 169.254.169.254.
• CloudTrail/Activity/Audit: watch for sts:GetCallerIdentity + enumeration bursts right after.
```

---

## 🧩 Provider / Platform Notes

```
• AWS — IMDSv2 + hop-limit + SCP/declarative policy is the control; check the account's
  ACTUAL imds defaults and per-instance settings, not the documented default.
• Azure — managed-identity token endpoint requires Metadata:true; SSRF that can't set headers
  is blocked, but header-settable SSRF (or RCE) still wins.
• GCP — requires Metadata-Flavor: Google; same caveat.
• Kubernetes — pods frequently reach cloud metadata unless egress is restricted; plus the
  mounted SA token is its own cluster-cred path (→ K8s page).
• Agentic apps — an LLM agent's HTTP tool is a new SSRF primitive (→ AI-LLM repo).
```

---

## 🧪 Build-a-Lab

```
• Stand up (in your own account) an EC2 host with a deliberately SSRF-able app and an
  over-broad role; retrieve a benign metadata field via the SSRF; then flip to IMDSv2-required
  + hop-limit 1 + metadata egress block and show the SSRF stops reaching creds.
• Deploy a pod without NetworkPolicy; show it reaches 169.254.169.254; add egress policy.
• Deliberately-vulnerable cloud labs (e.g. CloudGoat, flaws.cloud-style ranges) for guided practice.
```

Authorized accounts only. Use your own account/role for credential retrieval; treat any real creds as live (confirm identity read-only, report redacted, rotate).

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> **Runs fully locally — no real cloud, fake creds.** Complete runnable sample: **[`labs/ssrf-metadata/`](labs/ssrf-metadata/)** (mock IMDS + toy SSRF app + fix). Reproduces the Capital One shape safely.

**❌ Vulnerable** — a "fetch this URL" feature with no destination validation:

```python
@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")      # BUG: attacker controls the full URL
    return requests.get(url, timeout=3).text
```

**🎯 Prove it** — point the SSRF at the (mock) metadata endpoint and read the role creds:

```bash
python3 mock_imds.py & python3 vulnerable_app.py &      # local mock + app
curl "http://127.0.0.1:8000/fetch?url=http://127.0.0.1:8169/latest/meta-data/iam/security-credentials/lab-demo-role"
# => {"AccessKeyId":"FAKE-AKIA-LAB-EXAMPLE","SecretAccessKey":"FAKE-SECRET-CANARY-7F3A..."}
# EVIDENCE: VERIFIED (locally). On real infra these are live instance-role creds -> account access.
```

**✅ Fixed** — allow-list destinations + reject link-local/private/loopback (app side), and enforce IMDSv2 + least-privilege role (cloud side):

```python
if p.hostname not in ALLOWED_HOSTS: return "refused", 403
for res in socket.getaddrinfo(p.hostname, None):
    ip = ipaddress.ip_address(res[4][0])
    if ip.is_private or ip.is_loopback or ip.is_link_local: return "refused", 403
# cloud side: IMDSv2 (session token) + hop-limit 1 + scoped instance role + block egress to 169.254.169.254
```

> Breaking **either** edge — the app SSRF or the instance's metadata/role config — collapses the chain.

---

## ✅ Tester's Checklist

```
[ ] Found a server-side fetch (SSRF) or on-box exec reaching link-local
[ ] Identified the cloud provider (source IP / headers)
[ ] Confirmed metadata reachability with a BENIGN field (no creds)
[ ] Determined AWS IMDS version (v1 GET vs v2 token+header) — the ACTUAL config
[ ] Checked provider header requirements (Azure Metadata:true / GCP Metadata-Flavor)
[ ] Under ROE only: confirmed credentials obtainable; identity checked read-only; not used further
[ ] Assessed the instance role's scope (over-broad → escalation, → IAM page)
[ ] Checked pod→metadata egress + mounted SA token (K8s)
[ ] Graded EVIDENCE (reachability vs cred theft); scored CVSS v4.0 on the real config
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Verified** — Capital One (2019) SSRF → IMDSv1 → IAM role creds → S3; the catalyst for IMDSv2.
- **FACT: Likely (verify per account)** — IMDSv2 account-level default since Mar 2024 is opt-in/overridable; S3 BPA on new buckets since Apr 2023. Confirm the *account's actual* config.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted here; map per engagement.
- **EVIDENCE note** — CVSS vector is a reasoned per-scenario assessment; metadata reachability ≠ confirmed credential theft — grade them differently.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Unsecured Credentials: Cloud Instance Metadata API; Valid Accounts: Cloud Accounts (map IDs here).
- AWS — "Use IMDSv2" / metadata service docs; account-level IMDSv2 default (Mar 2024).
- Azure Instance Metadata Service; GCP metadata server docs (header requirements).
- Capital One (2019) breach analyses.
- CloudGoat / flaws.cloud (lab references).
