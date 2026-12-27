![AxiomLedger Technical & Security Architecture](assets/hero-technical.jpg)

# AxiomLedger Technical & Security Architecture Whitepaper

**Version:** 1.0 | **Date:** December 27, 2026 | **Audience:** Principal Engineers, DevSecOps Teams, Security Auditors, Platform Architects

---

## 1. System Overview & Architectural Goals

**AxiomLedger** is a deterministic, append-only cryptographic governance engine and runtime supervisor written in pure Rust. Its goal is to provide **provable, spawn-time enforcement and tamper-evident auditing** for autonomous AI agents across three identical deployment topologies: **Local** (`oakplume/axiumledger`), **Self-Hosted Enterprise Server** (`oakplume/axiumledger-server`), and **Managed Cloud SaaS** (`oakplume/axiumledger-cloud`).

### Core Design Invariants
1. **No Mutable State Database:** There is no SQL database or mutable state store. Every state transition is an Ed25519-signed, BLAKE3-chained, CRC32-framed `postcard` binary block written by a single-writer sequencer (`ledgerd`) with `sync_data()` durability. Full state (`LedgerState`) is deterministically reconstructed by replaying from Block 0.
2. **Zero-Trust From Spawn (Gate 0):** Enforcement begins at process launch, never after Gate 1. Proposing, approving, and executing are strictly separated across cryptographic identities and OS/network boundaries.
3. **Single Release Binary, Process-Isolated Daemons:** One compiled Rust binary (`axiomledger`) supervises isolated OS processes (`ledgerd`, `verus-oracle`, `swarm-runtime`) identically on Linux and Windows—preserving process isolation without multi-binary distribution complexity.
4. **Universal Agent Governance:** The cryptographic ledger and Policy Gateway govern all **6 Google Cloud PAA production agent types**—not just 5-Gate coding swarms.

---

## 2. Current Core Architecture (6-Crate Rust Workspace)

| Crate | Type | Responsibility & Security Invariants |
| :--- | :--- | :--- |
| **`ledger-proto`** | Library | Canonical `serde` + `postcard` wire format, `Block` / `Tx` enums, Ed25519 signing/verification, BLAKE3 hash chaining, CRC32 length-prefixed framing (`FrameWriter` / `FrameReader`). |
| **`ledger-core`** | Library | **Pure, side-effect-free** deterministic state machine (zero filesystem, clock, or network I/O). Enforces 5-Gate phase transitions, DAG acyclicity, optimistic CAS task locking (`expected_prev_hash == tip`), Separation of Duties (SoD), M-of-N auditor quorum, and mid-flight recovery (`IntentUpdated`, `BlueprintRevisionRequested`, `DagAmended`, `LeaseExpire`). |
| **`ledgerd`** | Daemon + Lib | Single-writer sequencer with `sync_data()` durability, `nng` IPC (`Rep0`/`Pub0`), content-addressed BLAKE3 `BlobStore`, native `rustls` TLS 1.3 / strict mTLS + Bearer-auth HTTP/1.1 + SSE server, structured query engine, Prometheus `/metrics`, and embedded Grafana-style Control Plane UI (`ui.html`). |
| **`verus-oracle`** | Daemon + Lib | Independent fresh-context verifier listening on `ledgerd`'s `Pub0` feed. Clones candidate commits into clean temp directories, validates every frozen spec file's BLAKE3 hash, scans git diffs for forbidden `#[verus::trusted]` / `#[verifier::external]` / `assume()` bypasses, and runs `cargo verus verify -- --no-cheating` or pluggable `--verify-cmd` before signing `ProofVerified` / `ProofRejected`. |
| **`swarm-runtime`** | Daemon + Lib | Runs `@coordinator` (lease expiry, retry escalation, task splitting) and worker pools (`--workers N`). Workers acquire CAS `LockClaim`s, execute pluggable `--worker-cmd` inside isolated `git worktree`s + OS sandbox, auto-commit on exit 0, post handoff blobs, and submit `ProofCandidate`. |
| **`harness-cli`** | Binary (`axiomledger`) | Unified CLI, process supervisor (`axiomledger up`), workspace bootstrap (`init`), diagnostics (`doctor`), sealed-ledger archival (`new-run`), compliance exports (`export-evidence --format json|slsa`), and Argon2id + ChaCha20-Poly1305 key custody (`protect-key`). |

---

## 3. Architectural Review: Critical Flaws Discovered & Resolved

Real-world testing surfaced three foundational flaws that drove **ADR-0001** (`docs_src/adr/0001-universal-agent-governance.md`):

### Flaw 1: Local Plaintext Key Forgery & Gate 0 Bypass
- **Finding:** On a single-user workstation, an AI coding agent running under the same OS user could read plaintext `human.key` / `auditor.key` and execute `axiomledger submit-intent` before human approval.
- **Immediate Local Remediation (Shipped in `e83f700`):**
  - `human.key` and `auditor.key` are encrypted at rest with **Argon2id (`m=19456, t=2, p=1`) + ChaCha20-Poly1305** (`AXIOMLEDGER-ENC-KEY-V1:<salt>:<nonce>:<ciphertext>`, AAD `axiomledger-key-v1`).
  - Passphrases are read strictly from the OS console TTY (`rpassword::prompt_password` via `CONIN$` / `/dev/tty`), blocking non-interactive `stdin` piping by agents.
  - All 13 human/auditor gate CLI commands refuse plaintext keys by default (`--allow-plaintext-key` required for CI/test fixtures only); `axiomledger doctor` flags plaintext keys and `axiomledger protect-key` upgrades existing keys in-place.
- **Target Structural Fix (ADR-0001):** Physically separate the **Context & Proposal Agent** (read-only + propose-only) from **Out-of-Band Human Approvals** (Control Plane WebAuthn/Passkey/SSO) and **Enforced Execution Agents** from process spawn (`Gate 0`).

### Flaw 2: Shared Coding & Control Plane GUI Assistant Execution Path
- **Finding:** `POST /api/v1/assistant` currently inherits `--worker` as its default `--assistant-cmd`, risking indirect prompt injection from untrusted ledger blobs into a shell-capable coding CLI, while assistant queries/responses are not yet audited on `ledgerd`.
- **Target Fix (ADR-0001):** Isolate the GUI Assistant as a dedicated read-only `EnterpriseAutomation` / Context-Proposal actor with zero shell/file-write tools, fed only a redacted, BLAKE3-hashed Context Bundle from `ledgerd`, with `prompt_hash`/`context_hash`/`response_hash` logged to an audit stream.

### Flaw 3: Single-Workflow Coupling vs. Heterogeneous Enterprise Agents
- **Finding:** `ledger-core` currently models only the 5-Gate coding workflow, leaving non-gated enterprise agents (e.g., customer-facing Gemini chat, internal workflow bots, ADK reasoning agents, A2A peer agents) outside AxiomLedger's enforcement and audit trail.
- **Target Fix (ADR-0001):** Introduce **6 PAA-Aligned Agent Profiles** and a **Policy & Audit Gateway** so every agent class is enforced from spawn and logged to the same cryptographic ledger.

---

## 4. Target Architecture (ADR-0001): 3-Role Split + 6 PAA Profiles

```mermaid
flowchart TB
    subgraph HumanPlane["Out-of-Band Human Authority (Zero Agent Access)"]
        H["Human / Auditor\n(Local: Encrypted Key + Passkey/TTY | Server & Cloud: OIDC + WebAuthn + KMS)"]
    end

    subgraph ProposalPlane["1. Context & Proposal Plane (Read-Only + Propose-Only)"]
        PA["Context & Proposal Agent / GUI Assistant\n• Read-only repo & redacted ledger\n• Submits Proposals ONLY (no write / shell / approval keys)"]
    end

    subgraph GovernancePlane["2. AxiomLedger Governance Core (ledgerd + Policy Gateway)"]
        Q["Pending Approval Queue\n(1-Click Approval Cards)"]
        PG["Policy & Guardrail Gateway\n(MCP / Tool Proxy + DLP + Capability Matrix)"]
        O["Deterministic Orchestrator\n(Frozen DAG / Graph Dispatcher)"]
        LD["Append-Only Ledger\n(BLAKE3 + Ed25519 + CRC32 + WORM Archive)"]
        V["Independent Verification Oracle\n(Zero-Egress Checkout + Spec Freeze + Verus / Verify Cmd)"]
    end

    subgraph ExecutionPlane["3. Enforced Execution Plane (6 Google Cloud PAA Profiles)"]
        P1["ConversationalExternal\n(Customer Web/Voice Chat)"]
        P2["EnterpriseAutomation\n(Internal Workflows + Per-User ACL)"]
        P3["CodingEngineering\n(5-Gate Sandboxed Swarms)"]
        P4["AutonomousReasoning\n(ADK LlmAgent + MCP + Memory Bank)"]
        P5["DeterministicOrchestrator\n(Sequential / Parallel / Loop / Graph)"]
        P6["SpecialistPeer\n(Attenuated Sub-Agents + mTLS A2A)"]
    end

    H <--> PA
    PA -->|"Propose"| Q
    H <-->|"1-Click Signed Approval"| Q
    Q -->|"Unlocks Policy / Tasks"| O
    O --> ExecutionPlane
    ExecutionPlane <-->|"Every tool call & response mediated"| PG
    PG -->|"ActionAudit / PolicyDenied"| LD
    P3 -->|"ProofCandidate"| V
    V -->|"ProofVerified / ProofRejected"| LD
    LD -.->|"Redacted read-only context"| PA
```

### Spawn-Time Policy Manifest Contract
Every agent across Local, Server, and Cloud is spawned with an immutable, signed manifest containing:
- `profile`: `ConversationalExternal | EnterpriseAutomation | CodingEngineering | AutonomousReasoning | DeterministicOrchestrator | SpecialistPeer`
- `identity`: Ephemeral Ed25519 key (Local) or OIDC/Workload Identity + KMS (Server/Cloud), optionally bound to an invoking human user for OBO/per-user ACL enforcement.
- `capabilities`: Explicit tool/MCP allowlist, filesystem/network sandbox tier, DLP rules, and hard caps (max steps, max lease, max loop iterations, max cost).
- `approval_policy`: `none` (read-only) | `risk-tiered` | `hitl-step` | `5-gate-coding`.

### Invisible External Enforcement Example (Customer-Facing Gemini Chat)
1. **Pre-Launch:** Internal admin approves a frozen `ConversationalExternal` policy on `axiumledger-server`, minting a scoped runtime credential for the Gemini chat service.
2. **Runtime:** Public website customers interact only with the website UI (never seeing AxiomLedger). Gemini has **no direct network route or API keys** to backend databases; every tool call traverses AxiomLedger's internal **Policy Gateway**.
3. **Enforcement:** Safe session-scoped reads execute in milliseconds (`ActionAudit` logged); prompt injections and disallowed tools are hard-blocked (`PolicyDenied` alert logged); high-risk actions (e.g., refunds > `$50`) route to the internal staff Approval Queue for 1-click SSO sign-off.

---

## 5. Three-Repository Open-Core Topology

| Repository | Scope & Artifacts | Key Dependencies / Build Guarantees |
| :--- | :--- | :--- |
| **`oakplume/axiumledger`** *(Local / Core)* | Pure Rust 6-crate workspace, single `axiomledger` binary, CLI, daemon supervisor, Control Plane UI, core docs & ADRs. | Pinned `rust-toolchain.toml`, authoritative `Cargo.lock`, `--locked` builds, `>= 95.00%` unit line coverage (`cargo-llvm-cov`), `clippy -D warnings`, `cargo machete`, `cargo deny`. |
| **`oakplume/axiumledger-server`** *(Self-Hosted Enterprise)* | Hardened non-root `Dockerfile` (SHA-256-verified binary fetch), K8s `StatefulSet` (`replicas: 1` single-writer), Helm chart, AWS/GCP/Azure VPC Terraform, enterprise mTLS/OIDC/KMS/WORM policy templates. | Consumes pinned release binaries from `oakplume/axiumledger`; enforces zero-egress Oracle pods and TLS 1.3 / strict mTLS. |
| **`oakplume/axiumledger-cloud`** *(Managed SaaS)* | Public onboarding website (**Local / Server / Cloud**), multi-tenant control plane API, and automated GCP Well-Architected tenant provisioner (`intent.md`, `specs/`, `dag.json`). | Deploys isolated per-tenant `axiumledger-server` stacks in AxiomLedger's GCP organization with dedicated VPCs, Cloud KMS, and GCS Bucket Lock (WORM). |

---

## 6. Security Audit Framework & Implementation Gap Analysis

### Objective Audit Standards (PASS / PARTIAL / FAIL Scorecard)
1. **OWASP ASVS 4.0.3 (Level 2 baseline; Level 3 for Cryptography & Access Control):** Codebase, Ed25519/Argon2id/ChaCha20-Poly1305/BLAKE3 hygiene, memory zeroization, OS key ACLs, `rustls` TLS/mTLS, constant-time Bearer auth, HTTP/SSE DoS limits, and `ui.html` XSS/CSP hardening.
2. **OWASP Top 10 for LLM Applications (2025):** Indirect prompt injection (`LLM01`), sensitive data/ITAR leakage (`LLM02`), improper output handling (`LLM05`), excessive agency (`LLM06`).
3. **NIST SSDF (SP 800-218) + SLSA v1.0:** Supply-chain integrity, `unsafe`/FFI audit (`nng-sys`), CycloneDX/SPDX SBOM generation, reproducible checksummed release binaries.

### Honest Current-State vs. Target-State Summary

| Capability | Current Status (`v0.1.0`) | Planned Next Milestone |
| :--- | :--- | :--- |
| Append-only Ed25519 + BLAKE3 + CRC32 ledger & 5-Gate engine | **Implemented** (`>= 95%` unit coverage) | Harden memory zeroization (`zeroize`) & strict Ed25519 verification audit |
| Local encrypted key custody (`Argon2id` + `ChaCha20-Poly1305` + TTY) | **Implemented** (`e83f700`) | Add OS file ACLs (`0600` / Windows DACL) & Passkey/WebAuthn 1-click UI unlock |
| Native `rustls` TLS/mTLS + Bearer HTTP/SSE + Grafana Control Plane | **Implemented** | Audit XSS/CSP/constant-time auth/rate-limits; add Pending Approval Queue UI |
| Independent Oracle (`verus-oracle` + `--verify-cmd`) & SLSA v1 export | **Implemented** | Audit git-hook/symlink/macro evasion & zero-egress container isolation |
| 3-Role Split (Proposal Agent / Out-of-Band Human / Enforced Agents) | **Specified (ADR-0001)** | Implement `PendingApproval` queue, read-only GUI Assistant, and Policy/MCP Gateway |
| 6 PAA Agent Profiles & `ActionAudit` ledger stream | **Specified (ADR-0001)** | Add `AgentProfile` manifest & `ActionAudit` `Tx` variants to `ledger-proto`/`ledger-core` |
| Enterprise OIDC/KMS/WORM (`server`) & GCP SaaS Provisioner (`cloud`) | **Scaffolded** | Execute read-only security audit on Local Core first, then build out Server & Cloud |
