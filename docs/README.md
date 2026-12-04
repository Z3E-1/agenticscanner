# Documentation guide

Use the capability catalog as the current source for what is declared, wired,
covered by regression sources, or supported by lab/release evidence:
[Capability Status](CAPABILITY_STATUS.md). Its editable evidence ledger is
[capability_evidence.json](capability_evidence.json); regenerate derived catalogs
with the commands in [CAPABILITY_EVIDENCE.md](CAPABILITY_EVIDENCE.md).

## Current contracts and evaluation

| Document | Purpose |
|---|---|
| [EXECUTION_POLICY.md](EXECUTION_POLICY.md) | SAFE-1 protected execution modes, admission, scope, limitations, and acceptance evidence. |
| [WEB_AUDIT_COVERAGE.md](WEB_AUDIT_COVERAGE.md) | Native web-audit work status, incompleteness, and reporting boundaries. |
| [IDENTITY_COVERAGE.md](IDENTITY_COVERAGE.md) | Identity × endpoint × method worklist and its current integration limits. |
| [API_COVERAGE.md](API_COVERAGE.md) | OpenAPI/Swagger observations, requirement presence, reports, and unsupported semantics. |
| [AUTH_VERIFICATION.md](AUTH_VERIFICATION.md) | Protected-page login proof and offline auth evaluation. |
| [RUNNER_EVALUATION.md](RUNNER_EVALUATION.md) | SSH profile configuration, preflight, and offline/local evaluation contracts. |
| [EXPLOIT_GENERATION.md](EXPLOIT_GENERATION.md) | Generation vs static acceptance vs canonical XSS fixture execution; no general sandbox claim. |
| [FINDING_LIFECYCLE.md](FINDING_LIFECYCLE.md) | Cross-scan finding comparison semantics and why `resolved` is not proof of remediation. |
| [RAG_ARCHITECTURE.md](RAG_ARCHITECTURE.md) | SAFE-1 retrieval-only mode, corpus provenance, ranking, learning filters and limits. |
| [SUPPORT_MATRIX.md](SUPPORT_MATRIX.md) | Product support levels for Kali, BlackArch, AI, browser, Metasploit, CI and local fixture evidence. |
| [COMPETITIVE_CAPABILITY_REVIEW.md](COMPETITIVE_CAPABILITY_REVIEW.md) | Dated product/market assessment and priorities; not a current certification. |

## Architecture and historical references

| Document | How to interpret it |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Developer orientation; file counts and architecture notes may age. |
| [FONKSIYON_ENVANTERI.md](FONKSIYON_ENVANTERI.md) | Generated source inventory, not runtime evidence. |
| [GELISTIRME_YOL_HARITASI.md](GELISTIRME_YOL_HARITASI.md) | Historical code/competitive analysis. Prefer the current TODO and capability catalog for status. |
| [scanner-dvwa-level-analysis.md](scanner-dvwa-level-analysis.md) | DVWA regression investigation; DVWA is one fixture, not product scope. |
| [TESTASP_ZAFIYET_REFERANSI.md](TESTASP_ZAFIYET_REFERANSI.md) | Historical live-target oracle; do not treat as an automated or repeatable product acceptance environment. |

## Product support boundaries

- Source declarations and wrapper presence do not certify runtime compatibility,
  detection quality, or release support.
- CI and in-memory fixtures provide bounded regression evidence; they do not
  certify Kali/BlackArch installations or real target performance.
- The protected SAFE-1 contract does not cover legacy execution paths or provide
  OS-level sandboxing. Browser and external-runner profiles remain blocked until
  separately reviewed runners and evidence exist.
- The Metasploit wrapper is partial and is not an active end-to-end agent tool.
  BlackArch and per-tool VM compatibility remain unverified unless the evidence
  catalog links explicit lab results.
