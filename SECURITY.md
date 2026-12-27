# Security Policy (`oakplume/axiumledger`)

## Supported Versions & Release Channels

| Channel | Version | Supported |
| :--- | :--- | :---: |
| **Latest** | `0.8.x` | Yes |
| **LTS** | `v0.8-lts` | Yes (security & critical bug fixes) |
| Legacy | `< 0.8.0` | No — please upgrade to `0.8.x` |

## Reporting a Vulnerability

Please **do not** open a public GitHub or Forgejo issue for suspected security vulnerabilities (including cryptographic flaws, gate-bypass vectors, Oracle anti-cheating evasions, sandbox escapes, or HTTP/mTLS issues).

Instead, report privately to:
- **Email:** `security@oakplume.com`
- **Include:** Affected repository (`axiumledger`, `axiumledger-server`, or `axiumledger-cloud`), commit hash or release tag, reproduction steps or proof-of-concept, and impact assessment.

## Response & Disclosure Timeline
- **Acknowledgement:** Within 2 business days.
- **Triage & Severity Assignment:** Within 5 business days (mapped to OWASP ASVS / OWASP LLM Top 10 / CVSS).
- **Remediation:** Critical/High vulnerabilities are prioritized for immediate patch releases on both **Latest** and **LTS** channels, accompanied by permanent negative regression tests and updated CycloneDX SBOM + SHA-256 release manifests.
