# Container Registry & Image Supply Chain — Cloud Red-Team Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Offensive Security Consultant | Web/API, Cloud, AI/LLM & Agentic Security
>
> **Category:** Container registry & image supply-chain security · **MITRE ATT&CK:** Supply Chain Compromise; Implant Internal Image; Valid Accounts *(techniques by name; confirm `Txxxx` IDs per engagement — FACT: Unverified for specific IDs)*
>
> **CIS / Frameworks:** CIS Docker/Kubernetes Benchmarks; SLSA; Sigstore/cosign *(FACT: Verify current versions)*
>
> **Severity:** Medium → Critical — a poisoned or secret-laden image runs everywhere it's deployed, with the workload's identity.
>
> **Real-world impact:** The container image is a trust artifact the whole cluster consumes. The findings I look for: secrets baked into layers, images pulled without signature/digest verification, writable/exposed registries, and the registry credentials themselves — any of which turns one image into cluster-wide (and cloud) compromise.

---

## 🧭 How To Read This Page

**Fundamentals → What Goes Wrong → Phase 1–3 → Real-World → Tooling → CVSS → Remediation → Detection → Platform notes → Build-a-Lab → Checklist → FACT summary → References.** Pairs with [Kubernetes-RBAC-and-Container-Escape.md](Kubernetes-RBAC-and-Container-Escape.md) (where images run) and [Secrets-In-Cloud.md](Secrets-In-Cloud.md) (secrets in layers). It is the container counterpart to the AI-LLM repo's model supply-chain page.

---

## 🟢 Start Here — Fundamentals

**The image supply chain, for a tester:**

```
   [ base image ] ─► [ Dockerfile build (+ deps, + secrets?) ] ─► [ image (layers) ]
         │                                                            │
         │                                                   pushed to REGISTRY
         │                                                            │
         └── pulled by ◄─────────── nodes/pods pull by TAG or DIGEST ─┘
                                            │
                                   runs with the workload's identity
```

**Three trust failures to test:**

```
1. WHAT'S IN the image   Secrets baked into layers; vulnerable/backdoored dependencies;
                         a malicious base image (typosquatted / trojaned).
2. HOW it's pulled       By mutable TAG (not digest) and WITHOUT signature verification →
                         an attacker who can push 'latest' or MITM the pull wins.
3. WHERE it lives        Registry exposed/anonymous/writable, or registry creds leaked →
                         push a poisoned image that everything then runs.
```

**The key insight:** an image is immutable *content* but is usually referenced by a *mutable tag*. If deployments pull `:latest` (or any tag) without pinning to a **digest** and verifying a **signature**, the content behind the tag can change under you. Admission-time signature verification (cosign + a policy controller) and digest pinning are what make the supply chain trustworthy — their absence is the finding.

**Glossary:**

```
Layer            An immutable filesystem diff; secrets in ANY layer persist even if "removed" later.
Tag vs digest    Tag (latest/v1) is mutable; digest (sha256:…) is immutable content-addressing.
Image signing    cosign/Sigstore signatures + an admission policy that verifies them.
SLSA             Supply-chain levels for software artifacts (provenance/build integrity).
Registry         Stores/serves images (ECR/ACR/GAR/Docker Hub/Harbor/self-hosted).
Admission control  K8s gate that can require signed/pinned/scanned images (OPA/Kyverno/connaisseur).
```

---

## 📖 What Goes Wrong (the catalogue)

```
• Secrets in layers — keys/tokens/.env baked in (even if deleted in a later layer, they
  persist in the earlier layer).
• Malicious/typosquatted base image — trojaned FROM image or a look-alike on a public registry.
• Vulnerable dependencies — outdated/CVE-laden packages in the image (SCA target).
• Pull by mutable tag, no verification — no digest pinning, no signature check → tag swap/MITM.
• Writable / exposed / anonymous registry — push a poisoned image; pull private images.
• Leaked registry credentials — in CI, env, or image → push access to internal images.
• No provenance (SLSA) — can't verify how/where the image was built.
• Implant internal image — attacker with registry access replaces a trusted internal image.
```

---

## 🔍 Phase 1 — Enumerate the Image Chain

```
1. Where do images come from? which registry (ECR/ACR/GAR/Docker Hub/Harbor/self-hosted)?
   public or private? base images from where?
2. How are they referenced in deployments — mutable TAG or pinned DIGEST? is there signature
   verification at admission (cosign + policy controller)?
3. Registry access — anonymous pull? writable? exposed endpoint? where are registry creds
   stored (CI/env/imagePullSecrets)?
4. Inside images — can you pull one and inspect layers for secrets + run SCA for vuln deps?
5. Build pipeline — who/what can push to the registry, and with what identity (→ CICD repo)?
6. Provenance — any SLSA/attestations, or trust-on-pull?
```

---

## 🧪 Phase 2 — Proving It Safely

```
• Secrets in layers: pull an image you're authorized to, extract/inspect layers, find a
  baked-in secret → EVIDENCE: VERIFIED. Redact the value; confirm validity read-only at most.
• No verification: show deployments pull by mutable tag with no signature/digest check →
  VERIFIED weakness (config evidence; no exploit needed).
• Writable/exposed registry: show you can push (a benign tagged test image) or pull private
  images anonymously → VERIFIED. Push only a harmless test artifact to a repo you're allowed
  to, and remove it.
• Leaked registry creds: demonstrate recovered creds authenticate (login) → VERIFIED; don't
  push a malicious image to a real internal repo.
```

> Prove the gap with inspection/config and a harmless test artifact. Never push a real malicious/backdoored image to a client registry or swap a production tag to "prove" it.

---

## 💥 Phase 3 — Impact & Chains

```
Chain A — Registry write / tag swap → poisoned image → cluster RCE (→ K8s page)
  Push a backdoored image to a tag that deployments pull unverified → code runs in every
  pod as the workload identity → cluster + cloud (via workload identity).

Chain B — Secrets in layers → lateral movement (→ Secrets page)
  Baked-in keys recovered from an image → reuse to access cloud/services.

Chain C — Malicious base image → widespread implant
  A trojaned/typosquatted base used across many builds → broad, quiet compromise.

Chain D — Leaked registry creds → implant internal image
  CI/env-leaked registry push creds → replace a trusted internal image → supply-chain foothold.

Chain E — Vulnerable deps in image → exploit at runtime
  Known-CVE packages in the running image → exploit the workload.
```

---

## 🌍 Real-World Incidents

```
Secrets baked into public images (recurring class)
  Large-scale scans repeatedly find live credentials in layers of public images.
  FACT: Likely as a class — cite the specific scan/report.

Malicious images on public registries
  Trojaned/cryptominer images and typosquats have been found on public registries.
  FACT: Likely as a class — cite the specific advisory.

Unsigned/unpinned pulls enabling tag-swap/MITM
  Well-understood weakness that admission-time signature verification + digest pinning address.
  FACT: Likely as a class.
```

> Image supply-chain is a config/trust class; cite specific scans/advisories and pull any CVE from its primary source — don't invent IDs.

---

## 🧰 Tooling & Automation

```
• Layer/secret inspection — dive (explore layers), trufflehog/gitleaks over the image FS,
  `docker history`/`crane`/`skopeo` to inspect without running.
• Image vuln scanning (SCA) — Trivy, Grype, Clair (CVEs + secrets + misconfig).
• Signing/verification — cosign (Sigstore) to sign/verify; policy controllers (Kyverno,
  Connaisseur, Sigstore policy-controller) to enforce at admission.
• Registry recon — anonymous pull tests; crane/skopeo to list/pull; check writability.
• Provenance — SLSA attestations / in-toto where present.
```

> Version-aware: record scanner + registry versions. Inspect with crane/skopeo/dive (no need to run untrusted images); run untrusted images only in an isolated sandbox.

---

## 📊 CVSS v4.0 — Example Assessment (reasoned, not official)

Representative **Chain A** (writable registry / tag swap → unverified pull → poisoned image runs cluster-wide):

```
Vector: CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H

Reasoning:
  AV:N        remote (push to a network registry).
  AC:L / AT:P low complexity; Present precondition = deployments pull the swapped tag unverified.
  PR:L        requires registry push access (leaked creds / writable registry).
  UI:N        pods pull automatically.
  VC/VI/VA:H  code executes in every pod as the workload identity → full impact.
  SC/SI/SA:H  subsequent systems = the cluster + cloud via workload identity.
```

> EVIDENCE: reasoned, not official. Secrets-in-layers alone (no deploy path) scores lower and chains via the Secrets page; a writable registry feeding unverified pulls scores at the top. Digest pinning + admission signature verification removes Chain A. Score the real posture.

---

## 🛡️ Remediation

```
1. Pin by digest + verify signatures. Reference images by sha256 digest; require cosign
   signatures at admission (Kyverno/Connaisseur/Sigstore policy-controller). No unverified
   mutable-tag pulls in production.
2. No secrets in images. Build with no baked secrets (multi-stage builds, build secrets not
   persisted); inject at runtime (→ Secrets page); scan images for secrets in CI.
3. Scan + gate. Trivy/Grype in CI and at admission; block high/critical CVEs and known-bad.
4. Trusted base images. Minimal/distroless, pinned by digest, from vetted sources; watch for
   typosquats.
5. Secure the registry. Authn + least-privilege push; private by default; no anonymous pull of
   private repos; protect registry creds (→ Secrets/CICD).
6. Provenance (SLSA). Generate + verify build provenance/attestations; restrict who can push.
7. Maintain an image/SBOM inventory; re-scan on new CVEs.
```

---

## 📡 Detection & Logging

```
• Alert on pushes to protected/internal repos and on tag overwrites of deployed images.
• Admission: deny + alert on unsigned / unpinned / unscanned images.
• Monitor registry auth from unexpected identities/IPs (leaked-cred signal).
• Flag images with baked secrets (CI scan) and high/critical CVEs.
• Watch for pulls of images not from approved registries.
```

---

## 🧩 Platform Notes

```
• ECR / ACR / GAR — IAM-gated push/pull; check repo policies + who can push; enable image
  scanning; use digest pinning + signature verification.
• Docker Hub / public — treat as untrusted; pin + verify; watch rate-limits and typosquats.
• Harbor / self-hosted — you own authn, RBAC, and anonymous-pull config; CIS-harden.
• Kubernetes — enforce image policy at admission; imagePullSecrets scope; see K8s page.
```

---

## 🧪 Build-a-Lab

```
• Build an image with a baked benign "secret"; recover it with dive/trufflehog; rebuild with
  multi-stage + runtime injection and re-scan clean.
• Stand up a local registry; deploy pulling by mutable tag with no verification; swap the tag
  to a benign modified image and show it deploys; then add digest pinning + cosign admission
  policy and show the swap is rejected.
```

Authorized systems only; benign test artifacts; remove anything you push; never deploy a real backdoored image or swap a production tag.

---

## 🧑‍💻 Hands-On — Dummy Lab (vulnerable → prove → fixed)

> 🧪 **Runnable lab:** [`labs/registry-image-supply-chain/`](labs/registry-image-supply-chain/) — clone-and-run (`vulnerable_registry.py → fixed_registry.py`), offline, no cloud (offline layer/signature sim).

> **Your own registry/image + dummy canary.** Show a secret baked into a layer and an unsigned image accepted — locally.

**❌ Vulnerable** — a secret copied into a build layer + no signature/provenance required:

```dockerfile
FROM python:3.12-slim
COPY .env /app/.env          # BUG: secret persists in an image LAYER even if later deleted
RUN pip install -r req.txt   # unpinned deps; no SBOM; image never signed
```

**🎯 Prove it** — recover the secret from history/layers and show an unsigned image deploys:

```bash
echo "CANARY-7F3A" > .env && docker build -t lab/app:1 .
docker history --no-trunc lab/app:1 | grep -i env        # the COPY layer is visible
docker save lab/app:1 | tar -tf - | head; # extract layers → grep for CANARY-7F3A  => recovered
cosign verify lab/app:1 2>&1 || echo "no signature — yet the cluster pulls it anyway"   # EVIDENCE: VERIFIED
```

**✅ Fixed** — no secrets in images, pin + scan, sign + enforce verification:

```dockerfile
# use build secrets (--mount=type=secret) or runtime injection; never COPY secrets into a layer
```
```bash
trivy image lab/app:1            # scan for CVEs/secrets as a CI gate
cosign sign lab/app:1            # sign; admission controller REQUIRES a valid signature + SLSA provenance
```

> Image layers are append-only — a deleted file still lives in an earlier layer. Rotate any secret found in an image.

---

## ✅ Tester's Checklist

```
[ ] Identified registries + base-image sources (public/private, vetted?)
[ ] Checked deployments pull by DIGEST and verify SIGNATURES at admission (vs mutable tag)
[ ] Tested registry access (anonymous pull? writable? exposed?) with a benign artifact
[ ] Located registry credentials (CI/env/imagePullSecrets) (→ Secrets/CICD)
[ ] Inspected image layers for baked secrets (→ Secrets page)
[ ] Ran SCA (Trivy/Grype) for vulnerable deps + known-bad
[ ] Checked build provenance / SLSA attestations + who can push
[ ] Proved gaps via inspection/config + harmless test artifact (no real poisoned image)
[ ] Graded EVIDENCE; scored CVSS v4.0 on the real pull/verification/registry posture
```

---

## 🔎 Remaining Uncertainty / FACT Summary

- **FACT: Likely (class)** — secrets in image layers, malicious/typosquatted images, unsigned/unpinned pulls as primary image-supply-chain risks; cite the specific scan/advisory.
- **FACT: version-dependent** — specific image/runtime CVEs; pull from primary sources, don't assert from memory.
- **FACT: Unverified** — specific MITRE ATT&CK `Txxxx` IDs not asserted; map per engagement.
- **EVIDENCE note** — prove via inspection/config + harmless artifact; CVSS vector is reasoned per-scenario.

---

## 📚 References (verify before quoting in client work)

- MITRE ATT&CK — Supply Chain Compromise; Implant Internal Image (map IDs here).
- Sigstore / cosign; SLSA; CIS Docker & Kubernetes Benchmarks.
- Trivy / Grype / dive / crane / skopeo documentation.
- ECR / ACR / GAR / Harbor security docs.
