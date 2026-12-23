# Contributing

Thanks for your interest. This is a personally maintained field-notes repository on offensive security for cloud environments. Contributions, corrections, and suggestions are welcome within the conventions below.

## Ground rules

- **Authorized, lawful content only.** Everything here is for testing cloud accounts you own or are explicitly authorized to assess. Don't contribute anything that targets a real, live third-party environment, or that functions as a working exploit against one.
- **No secrets, account IDs, or PII.** Never include real cloud credentials, keys, tokens, account/subscription/project IDs, or personal data — even in examples. Use obvious placeholders and lab-only values.
- **Verify provider defaults.** Cloud defaults change often. Any claim about a provider default (e.g. IMDSv2, S3 Block Public Access, default encryption) must be labeled for confidence — **FACT: Verified / Likely / Unverified** — and note "verify current default / the account's actual config." Don't state a default as permanent.
- **Framework IDs are labeled.** Any MITRE ATT&CK `Txxxx`, CIS control, CWE, CVE, or CVSS reference must cite its source and confidence. Don't assert an ATT&CK/CVE/CVSS ID you haven't checked against the primary source.
- **Keep the two grading scales separate.** Finding evidence is graded **EVIDENCE: VERIFIED / STRONG SIGNAL / WEAK SIGNAL / THEORETICAL**; factual claims are graded **FACT:** as above. A graph edge shown by analysis is STRONG SIGNAL, not VERIFIED.
- **Safety first on cloud actions.** Prefer read-only enumeration. Flag anything mutating/costly/irreversible; any live step should be minimal, reversible, ROE-gated, and reverted. Never present stealing live credentials or granting admin as a casual probe.

## Page format

New pages follow the existing template: title + author/category blockquote (ATT&CK/CIS mapping + FACT labels), a "Start Here" fundamentals primer, the attack surface, Phase 1–3 (enumerate → prove safely → impact & chains), real-world incidents, tooling, a reasoned CVSS v4.0 assessment, remediation, detection, provider notes, a build-a-lab section, a checklist, a FACT summary, and references. Organise each page under the right attack surface (Identity / Compute & Metadata / Storage / Containers & K8s / Detection & Movement).

## How to contribute

1. Open an issue describing the change or the page you'd like to add.
2. For edits, open a pull request against `main` with a clear description.
3. Keep formatting clean and copy-paste-ready (code blocks for commands/payloads, tables for comparisons).

All contributions are accepted under the repository's CC BY 4.0 content license.
