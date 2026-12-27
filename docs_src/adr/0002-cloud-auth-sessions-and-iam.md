# ADR-0002: Unified Account Auth, Multi-Instance OAuth Sessions, Role Panels, and Least-Privilege IAM

- **Status:** Accepted
- **Date:** 2026-12-27
- **Scope:** `oakplume/axiumledger-cloud` (Website, Control Plane, GCP IAM Bridge), `oakplume/axiumledger-server` (OIDC/Session Verification), `oakplume/axiumledger` (Local CLI `axiomledger login` & Session Auth)

---

## 1. Context

AxiomLedger users need a single, effortless web & CLI login (similar to **AWS IAM Identity Center / AWS Login Sessions**) that works across **multiple isolated Cloud instances, Self-Hosted Server instances, and Local workstations**, while enforcing **strict least-privilege access control**, clear **cross-org vs. in-org boundaries**, and **safe GCP IAM integration** inside AxiomLedger's GCP organization.

---

## 2. Decision

### 2.1 Unified Root Identity & Multi-Instance "Sessions" (OAuth 2.1 + PKCE + WebAuthn)

1. **Single AxiomLedger Account (`app.axiomledger.com`):**
   - Users authenticate once with **OAuth 2.1 + PKCE + WebAuthn/Passkeys** (or federated corporate SSO via Okta / Entra ID / Google Workspace).
   - Local CLI and IDE sidecars authenticate via **OAuth Device Authorization / PKCE Flow** (`axiomledger login`), eliminating static long-lived API keys.
2. **Short-Lived, Instance-Scoped Sessions (STS Pattern):**
   - One AxiomLedger account can belong to multiple organizations and multiple instances (`acme-prod-gcp`, `acme-staging-gcp`, `boeing-itar-k8s`, local workstation).
   - Selecting an instance mints a **short-lived (15–60 min), audience-scoped OAuth/OIDC Session Token** (`aud = <instance_id>`, `org_id`, `role`, `permissions`) valid *only* for that single instance.
3. **Account & Active Sessions Panel:**
   - Every user has a dedicated **Account & Sessions** view showing profile settings, MFA/Passkey devices, and every active web/CLI/mobile session across all instances—with **1-click Session Revocation**.

---

### 2.2 Four Strict Role Panels (Cross-Org vs. In-Org Boundary)

| Role Panel | Scope | Who Holds It | Least-Privilege Capabilities & Hard Boundaries |
| :--- | :--- | :--- | :--- |
| **1. Super Admin Panel** | **Cross-Org (Platform-Wide)** | **AxiomLedger employees only** | Platform health, GCP org quotas, tenant provisioning/suspension, global billing ops, and immutable break-glass audit logs. **Zero default access to customer KMS keys, customer source code, or plaintext customer ledgers.** Any support elevation requires time-boxed JIT approval + customer consent. |
| **2. Org Admin Panel** | **Single Organization (Highest Non-Employee Role)** | Customer CTO / DevSecOps Lead | Highest access available to any non-AxiomLedger employee. Manages their org's Cloud/Server instances, corporate SSO/OIDC federation, user lifecycle, billing, Org Policies (6 PAA Profiles, M-of-N auditor quorum, protected paths), and **Granular IAM Permission Sets** strictly inside their own org. |
| **3. Moderator / Auditor Panel** | **Single Org (Assigned Instances / Queues)** | Security Auditors, Compliance Reviewers, Support Leads | Separation-of-Duties (SoD) Gate 2 / Gate 5a reviews, escalated HITL agent approvals (e.g., high-value refunds or mutating automation), prompt-injection alert triage, and read-only compliance evidence exports. Cannot modify IAM or self-approve own commits. |
| **4. User Panel** | **Self + Assigned Instances** | Developers, Operators, Support Reps | Personal account info, Passkey/MFA settings, Multi-Instance Session Switcher, active session management/revocation, personal `axiomledger login`, and 1-click Approval Cards explicitly assigned to them. |

---

### 2.3 Least-Privilege + Ease-of-Use IAM Model (Presets + Granular IAM + GCP IAM Bridge)

To keep least privilege effortless:
1. **Default Least-Privilege Presets (Zero-Config):** 95% of teams simply assign one of the built-in roles (`User`, `Moderator/Auditor`, `Org Admin`) scoped to specific instances—no manual policy authoring required.
2. **Optional Granular IAM Permission Sets (Enterprise Power Mode):** Org Admins can attach fine-grained, AWS-IAM-style allow/deny rules scoped by `org`, `instance`, `repo`, `agent_profile`, `action` (e.g., `ledger:approve:gate3`, `agent:policy:write`, `evidence:export`), and optional **Just-In-Time (JIT)** time-boxed elevation.
3. **Safe GCP IAM Integration (Zero Cross-Tenant Exposure):**
   - Each customer Cloud instance runs in a **dedicated GCP Project** under a customer Folder (`orgs/<axiom>/folders/<org_id>/projects/<instance_id>`) with isolated VPC, Cloud KMS key ring, and GCS Bucket Lock (WORM).
   - Customers **never** receive raw GCP Console IAM over AxiomLedger's master GCP org. Instead, AxiomLedger's Control Plane evaluates the user's AxiomLedger IAM policy and exchanges their session via **GCP Security Token Service (STS) + Workload/Workforce Identity Federation + GCP IAM Conditions** for ephemeral, single-tenant credentials.
   - Customers on Google Cloud can optionally sync their existing **Google Workspace / Cloud Identity groups** directly to AxiomLedger Permission Sets via OIDC group claims.
