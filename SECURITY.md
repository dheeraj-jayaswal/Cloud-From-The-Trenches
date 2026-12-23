# Security Policy

## About This Repository

This repository is an **offensive-security reference for cloud environments** — field notes, methodology, payloads, and checklists for testing AWS, Azure, GCP, and Kubernetes, mapped to MITRE ATT&CK (Cloud/Containers), CIS Benchmarks, and CSA CCM. It does **not** contain a running service, real infrastructure, or any live account reference. Every technique here is written for **authorized testing on cloud accounts/subscriptions/projects you own or have explicit written permission to assess**, and for reproduction in disposable labs (e.g. CloudGoat).

Any real-world incident referenced (e.g. the 2019 Capital One SSRF→IMDS breach) is cited from public post-incident analyses for educational and defensive purposes; this repository publishes no exploit against any live third-party environment.

## Reporting a Security Concern

If you find something in this repository that could be a genuine security concern, please report it privately rather than opening a public issue. This includes:

- Any real, working cloud credential, access key, token, or secret accidentally left in a file or commit history
- Any real account ID, resource name, or personally identifiable information that shouldn't be public
- Any payload or command that could cause unintended damage or cost if run without context, or that isn't clearly flagged as lab-only / requiring authorization
- Any broken or misleading link that could redirect to a malicious destination
- Any factual error in a mapping (ATT&CK/CIS/CVE/CVSS) or a stale provider-default claim that could mislead a reader in a client deliverable

**To report:** Please open a private security advisory via this repository's **Security** tab ("Report a vulnerability"), or reach out directly via [LinkedIn](https://linkedin.com/in/dheerajkumarjayaswal).

Please do not open a public GitHub issue for sensitive findings — this gives time to review and fix before the detail is public.

## Responsible Use

The payloads and techniques here are for lawful, authorized cloud security testing and defensive research only. Cloud testing can trip provider abuse monitoring, incur cost, and affect shared infrastructure — stay inside scope, prefer read-only enumeration, and never test accounts you don't own or lack written permission to assess. The author accepts no liability for misuse.

## What This Policy Does Not Cover

- Disagreements about technique, mapping, or methodology (open a regular issue or discussion)
- Requests to add new topics/providers (also fine as a regular issue)
- General questions about the material

## Response

This is a personally maintained repository, not a funded project with an SLA. I'll do my best to respond and address anything genuine as quickly as I reasonably can.

---

Thank you for helping keep this resource accurate and safe to use.
