# CI/CD → Cloud OIDC Federation Abuse — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Mobile, Cloud, AI/LLM & Agentic Security
>
> **Category:** Over-permissive OIDC trust from CI/CD into cloud · **MITRE ATT&CK:** Valid Accounts (Cloud) / Trusted Relationship *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)* · **Providers:** GitHub Actions / GitLab / others → AWS `AssumeRoleWithWebIdentity`, GCP Workload Identity Federation, Azure federated credentials *(FACT: verify current claim formats)*
>
> **Severity:** High → Critical — a loose OIDC trust condition lets an unintended repo, branch, fork, or pull-request workflow mint real cloud credentials. It's the modern replacement for long-lived CI secrets, and when mis-scoped it's worse (silent, keyless, broad).
>
> **Real-world impact:** Teams (rightly) move off long-lived cloud keys in CI to **OIDC federation** — the CI provider issues a short-lived token, the cloud role's trust policy validates its claims, and the job gets temporary credentials. The catch is the **trust condition**: if it matches on a wildcard `sub` (any repo in the org, any branch, any PR) or doesn't pin the audience, an attacker who can run a workflow in *any* trusted repo — or open a pull request — can assume the cloud role. This page is the OIDC-trust assessment on the cloud side (the pipeline side lives in the CICD-Goat repo).

---

## 🧭 How To Read This Page

**Fundamentals → The Catalogue → Phase 1 (map OIDC trust) → Phase 2 (prove safely) → Phase 3 (impact & chains) → Real-World → Tooling → CVSS v4.0 (reasoned) → Remediation → Detection → Platform notes → Build-a-Lab → Hands-On → Checklist → FACT summary → References.**

---

## 🟢 Start Here — Fundamentals

**The one idea:** OIDC federation replaces a stored secret with **trust in a signed token's claims**. Security now depends entirely on the cloud role's trust policy pinning those claims tightly — the issuer, the audience, and above all the `sub` (subject: which repo/branch/environment). A `sub` condition that uses a wildcard, or trusts an entire org, or allows pull-request context, turns "our deploy pipeline can assume this role" into "a lot of people can."

**Why it's distinct from secrets-in-cloud:** there's no secret to steal — the credential is minted on demand from a token. The vulnerability is in **who the role trusts to present that token**, i.e. the trust-condition scope, not a leaked value.

**Glossary:**

```
OIDC federation      CI provider issues a signed JWT; cloud role trusts its claims → short-lived creds.
iss (issuer)         The OIDC provider URL (e.g. token.actions.githubusercontent.com).
aud (audience)       Who the token is for (e.g. sts.amazonaws.com) — must be pinned.
sub (subject)        The identity: e.g. repo:ORG/REPO:ref:refs/heads/main, or ...:pull_request, ...:environment:prod.
Trust condition      The cloud role policy matching iss/aud/sub (StringEquals vs StringLike wildcard).
Pull-request context A sub like repo:ORG/REPO:pull_request — attacker PRs can run with it if trusted.
```

**The question per federated role:**

```
1. Which ISSUER + AUDIENCE does the role trust, and are both pinned?
2. How tight is the SUB condition — a specific repo+branch/environment, or a wildcard/org-wide/PR?
3. What does the role grant — and could an unintended repo/branch/fork/PR assume it?
```

---

## 📖 The Catalogue (what goes wrong)

```
SUB SCOPE TOO BROAD
  • StringLike "repo:ORG/*:*" — ANY repo in the org, ANY ref, can assume.
  • "repo:ORG/REPO:*" — any branch/tag/PR of that repo (a feature branch or PR can deploy to prod).
  • Trusting pull_request context — an attacker's PR workflow mints creds.
  • Matching only the org, or a prefix, letting a newly-created/renamed repo qualify.

AUDIENCE / ISSUER
  • aud not pinned (or wildcard) — token meant for another audience accepted.
  • Wrong/legacy issuer thumbprint config; trusting an issuer you don't control.

ROLE POWER
  • The federated role is over-privileged (admin-ish), so any qualifying workflow = admin.
  • Same role reused across environments (dev PR can touch prod).

OTHER PROVIDERS
  • GCP Workload Identity Federation / Azure federated credentials with the same loose subject/claim
    mapping mistakes.
```

---

## 🔍 Phase 1 — Map OIDC Trust

```
1. Find federated roles: trust policies with a web-identity/OIDC principal (the CI provider's issuer).
2. For each: extract iss, aud, and the sub condition (StringEquals vs StringLike + the exact pattern).
3. Flag wildcards / org-wide / PR-context / unpinned audience.
4. Note the role's permissions and which environments it can touch.
5. Determine who can run a workflow in a trusted repo (and whether external PRs run with the trust).
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Analysis first: show the trust condition's sub pattern is a wildcard / org-wide / allows PR → it
  trusts more than the intended pipeline → VERIFIED-by-analysis.
• Demonstrate safely in YOUR OWN org/repo: from a DIFFERENT repo/branch (or a PR) that the loose
  condition still trusts, run a workflow that assumes the role and prints the caller identity
  (sts:GetCallerIdentity) — proving an unintended context got credentials. Stop at identity; don't act.
• Never test against someone else's org; use repos/accounts you control.
```

> The clean proof is assuming the role from a context that *shouldn't* be able to (a second repo, a branch, a PR in your own org) and showing `GetCallerIdentity` succeeds — credentials minted for an unintended workflow. Stop there.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Any-org-repo → cloud role
  sub "repo:ORG/*:*" → create/compromise any repo in the org → its workflow assumes the role → cloud
  access (scope = the role, often broad).
Chain B — PR from a fork → cloud creds
  Trusting pull_request context → an external contributor's PR workflow mints credentials → supply-
  chain-style cloud compromise.
Chain C — Feature branch → prod
  "repo:ORG/REPO:*" + a prod-capable role → a non-main branch deploys to / reads prod.
Chain D — Over-privileged federated role → account
  Qualifying workflow + admin-ish role → account takeover (→ IAM / Cross-Account pages).
Chain E — CI compromise → cloud (pipeline side)
  A compromised build step uses the (legitimately trusted) OIDC to reach cloud (→ CICD-Goat repo).
```

---

## 🌍 Real-World Incidents

```
Loose OIDC sub conditions
  Mis-scoped GitHub Actions OIDC trust (wildcard sub / org-wide / PR context) granting unintended cloud
  access is a documented, recurring misconfiguration class. FACT: Likely as a class — cite the specific
  write-up/advisory you reference.
```

> OIDC-trust misconfig is a current, well-documented class. Cite the specific source and confirm the claim format for the provider; don't assert from memory.

---

## 🧰 Tooling & Automation

```
• Trust-policy review — enumerate federated roles + parse iss/aud/sub conditions (native get-role /
  ScoutSuite/Prowler; grep IaC for aws_iam_role trust + "token.actions.githubusercontent.com").
• IaC scanning — Terraform/CloudFormation for OIDC role definitions with StringLike wildcards.
• Safe demo — a workflow in a repo you own that runs aws sts get-caller-identity via the OIDC action.
```

> Version-aware: claim formats + recommended conditions change per provider (GitHub/GitLab/GCP/Azure) — confirm the current `sub`/`aud` format and best-practice condition.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain A** (federated role trusts `repo:ORG/*:*` and grants broad access):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N / AC:L / AT:P  remote via the CI provider's OIDC; Present precondition = a wildcard sub condition.
  PR:L                attacker needs the ability to run a workflow in SOME trusted repo (often low bar
                      in a big org; PR context can make it PR:N — justify which).
  UI:N                no victim interaction.
  VC/VI/VA:H          broad federated role → full impact in the account.
  SC/SI/SA:H          subsequent systems = whatever the role reaches.
```

> EVIDENCE: reasoned, not official. The swing factors are the **sub scope** (org-wide/PR vs pinned) and the **role's power**. A tightly-pinned `sub` with a least-privileged role is fine; a wildcard sub with an admin role is critical. If external PRs are trusted, PR:N and the attacker pool is huge.

---

## 🛡️ Remediation

```
1. Pin the sub tightly. StringEquals on the exact repo + ref/environment, e.g.
   repo:ORG/REPO:ref:refs/heads/main or repo:ORG/REPO:environment:prod — never StringLike wildcards,
   never org-wide, and don't trust pull_request context for privileged roles.
2. Pin issuer + audience. Exact iss; aud = the cloud STS audience (sts.amazonaws.com); keep provider
   issuer/thumbprint config current.
3. Least-privilege the federated role. Minimal permissions; separate roles per environment (a PR/dev
   workflow must not reach prod).
4. Prefer environment-scoped trust + required reviewers/approvals for prod deploys.
5. Scan IaC + roles for wildcard OIDC conditions in CI; alert on new federated roles.
6. Same discipline on GCP Workload Identity Federation / Azure federated credentials (tight subject
   mappings + attribute conditions).
```

---

## 📡 Detection & Logging

```
• Alert on AssumeRoleWithWebIdentity from unexpected sub (repo/branch/PR) values; log the sub claim.
• Flag trust-policy changes introducing StringLike/wildcard sub or pull_request context.
• IaC CI checks rejecting wildcard OIDC conditions; inventory federated roles + their sub scope.
```

---

## 🧩 Platform Notes

```
• AWS — IAM role with web-identity trust (token.actions.githubusercontent.com); Condition on
  ...:aud (sts.amazonaws.com) and ...:sub; use StringEquals, not StringLike, for sub.
• GCP — Workload Identity Federation: provider + attribute mapping/condition on the subject; pin the
  repo/ref attribute.
• Azure — federated identity credentials on an app/UAMI: issuer + subject must match the exact repo/
  environment.
```

---

## 🧪 Build-a-Lab

```
• In your own org + sandbox account: create an OIDC role trusting sub "repo:ORG/*:*"; from a SECOND
  repo (or a branch/PR) run a workflow that calls aws sts get-caller-identity → it succeeds (unintended
  context got creds). Then pin sub to one repo+branch and show the second repo/PR is denied.
```

Your own org/account/repos only; stop at caller identity; least-privilege the role.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/cicd-oidc-federation/`](labs/cicd-oidc-federation/) — clone-and-run (`vulnerable_oidc.py` → `fixed_oidc.py`), offline; an OIDC trust-condition evaluator (no cloud/CI).

**❌ Vulnerable** — the role trusts a wildcard `sub` (any repo in the org, any ref, incl. PRs):

```python
TRUST = {"aud": "sts.amazonaws.com", "sub_condition": ("StringLike", "repo:myorg/*:*")}   # BUG
```

**🎯 Prove it** — a token from a *different* repo / a pull request still matches and gets creds:

```bash
python3 vulnerable_oidc.py
# token sub=repo:myorg/attacker-repo:ref:refs/heads/main -> ALLOWED
# token sub=repo:myorg/app:pull_request                  -> ALLOWED  (a PR mints creds!)
# EVIDENCE: VERIFIED-by-analysis; a GetCallerIdentity from a 2nd repo you own confirms it.
```

**✅ Fixed** — pin issuer + audience + exact repo and ref with StringEquals:

```python
TRUST = {"iss": "token.actions.githubusercontent.com", "aud": "sts.amazonaws.com",
         "sub_condition": ("StringEquals", "repo:myorg/app:ref:refs/heads/main")}
# attacker-repo / PR / feature-branch tokens -> DENIED; only main of myorg/app -> ALLOWED
```

> The credential is minted from a token, so security = how tightly the role pins the claims. Pin `sub` with StringEquals to the exact repo+ref/environment, never a wildcard or PR context, and least-privilege the role per environment.

---

## ✅ Tester's Checklist

```
[ ] Enumerated federated (OIDC web-identity) roles and parsed iss / aud / sub conditions
[ ] Flagged wildcard/StringLike sub, org-wide trust, pull_request context, unpinned audience
[ ] Noted the role's permissions + which environments it can reach (PR/dev vs prod separation)
[ ] Proved in YOUR OWN org: a 2nd repo / branch / PR assumes the role (GetCallerIdentity); stopped at identity
[ ] Checked IaC for wildcard OIDC conditions; checked GCP WIF / Azure federated creds the same way
[ ] Graded by sub scope × role power (wildcard+admin = critical; PR-trusted = large attacker pool)
[ ] Mapped to MITRE ATT&CK (valid accounts / trusted relationship); cross-ref CICD-Goat (pipeline side)
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — mis-scoped OIDC `sub` (wildcard/org-wide/PR) granting unintended cloud access as a documented current class; cite the specific write-up in a deliverable.
- **FACT: Verify per provider** — the exact `sub`/`aud`/issuer claim formats and recommended conditions differ (GitHub/GitLab/GCP WIF/Azure) and change; confirm current docs.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — trust-condition analysis = STRONG SIGNAL; assuming the role from an unintended context in your own org = VERIFIED; grade by sub scope × role power.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Valid Accounts (Cloud) / Trusted Relationship (map IDs).
- GitHub Actions OIDC hardening (sub/aud conditions) docs; AWS IAM web-identity trust & `aws-actions/configure-aws-credentials`.
- GCP Workload Identity Federation; Azure federated identity credentials docs.
- ScoutSuite / Prowler; IaC scanners (tfsec/checkov) for OIDC role conditions.
- Related: Secrets-In-Cloud · IAM-Privilege-Escalation · Cross-Account-Trust-and-Organization-Attacks · CICD-Goat-Vapt-Writeup (pipeline side).
