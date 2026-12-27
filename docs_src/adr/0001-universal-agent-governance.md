# ADR-0001: Universal Spawn-Time Agent Governance, Proposal/Execution Split, and PAA Agent Profiles

- **Status:** Accepted
- **Date:** 2026-12-27
- **Scope:** `oakplume/axiumledger` (Local / Core), `oakplume/axiumledger-server` (Self-Hosted Enterprise), `oakplume/axiumledger-cloud` (Managed SaaS)

---

## 1. Context & Problem Statement

During local testing and architecture review, three structural security flaws were identified across all deployment tiers:

1. **Ungoverned Pre-Gate-1 Window ("Gate 0"):** Enforcement previously began only *after* Gate 1 (`IntentSubmitted`). An AI coding agent spawned to gather context and draft `intent.md`, `specs/`, and `dag.json` operated with the same CLI/filesystem reach as an approved worker—allowing it to advance gates or mutate files before human sign-off.
2. **Shared Coding & GUI Assistant Execution Path:** The Control Plane GUI Assistant (`--assistant-cmd`) inherited the same coding CLI binary as development workers and lacked a dedicated read-only identity, redacted context boundary, and cryptographic audit trail.
3. **Heterogeneous Production Agent Workflows:** Enterprise deployments run more than 5-Gate coding swarms (e.g., customer-facing Gemini chat bots, internal workflow automation, ADK reasoning agents, remote A2A peer agents). You cannot force a customer-facing chat bot into a 5-Gate coding DAG, yet security teams still require **spawn-time capability enforcement** and **tamper-evident action auditing** across every agent.

---

## 2. Decision

AxiomLedger adopts a **Universal Spawn-Time Governance Architecture** built on four pillars that work identically across **Local**, **Server**, and **Cloud**.

### Pillar 1: Strict 3-Role Separation From Spawn (Gate 0)

No agent may both **propose** and **approve**, and no agent may **execute** without a prior human-signed policy or task approval.

```mermaid
flowchart LR
    H["Human Authority\n(Out-of-Band: Passkey / SSO / TTY)"]
    PA["1. Context & Proposal Agent\n(Read-Only + Propose-Only)"]
    LD["2. AxiomLedger Core\n(Approval Queue + Orchestrator + Policy Gateway + ledgerd)"]
    EA["3. Enforced Execution Agent(s)\n(6 PAA Profiles — Sandboxed)"]

    H <-->|"Chat & context"| PA
    PA -->|"Submit Proposal ONLY"| LD
    LD <-->|"1-Click Out-of-Band Approve / Reject"| H
    LD -->|"Dispatch approved task / policy contract"| EA
    EA -->|"Signed ActionAudit / ProofCandidate"| LD
    LD -.->|"Redacted read-only context"| PA
```

1. **Context & Proposal Agent (Read-Only + Propose-Only):**
   - Launches at spawn with **read-only** repo/ledger access, **zero** shell/file-write permissions, and **zero** human/auditor approval credentials.
   - Gathers context from the human, drafts proposals (`PendingIntent`, `PendingBlueprint`, `PendingDag`, or HITL approval cards), and submits them to `ledgerd`'s **Pending Approval Queue**.
   - The **Control Plane GUI Assistant** runs strictly as an instance of this read-only/propose-only role over a redacted context bundle.
2. **Human Approval Authority (Out-of-Band):**
   - Approvals never execute inside an agent's shell or chat loop.
   - Humans approve out-of-band via the Control Plane UI (desktop or mobile) or a dedicated authenticated human CLI using credentials unreachable by any agent (**Local:** encrypted key + TTY / OS Passkey / Windows Hello / TouchID; **Server & Cloud:** OIDC/SSO + WebAuthn / Cloud KMS).
3. **Enforced Execution Agent(s):**
   - Receive tasks and scoped runtime credentials **only** after human sign-off.
   - Execute strictly inside their assigned capability boundary (worktree/OS sandbox, zero-egress K8s pod, or Policy Gateway) and never hold approval authority.

---

### Pillar 2: Six PAA-Aligned Agent Profiles

AxiomLedger's `AgentProfile` taxonomy aligns directly with the **6 Google Cloud Professional Agentic Architect (PAA)** production agent types so every agent class has a first-class, spawn-enforced policy contract:

| Profile | PAA Agent Type | Workflow Model | Spawn-Time Hard Enforcement | Ledger Audit Trail |
| :--- | :--- | :--- | :--- | :--- |
| **`ConversationalExternal`** | Customer-Facing Conversational (e.g., CX Agent Studio, web/voice Gemini chat) | State-route guardrails + human rep handoff | Zero internal repo/shell access; frozen route/prompt policy; mandatory PII/DLP filter; direct backend API access blocked (Policy Gateway only) | `SessionStarted`, `RouteTransition`, `GuardrailVerdict`, `HumanHandoff`, BLAKE3 hashes of redacted transcripts |
| **`EnterpriseAutomation`** | Internal Process & Enterprise Automation (e.g., Gemini Enterprise Workflow Builder, AxiomLedger GUI Assistant) | Scheduled / multi-step workflows with HITL checkpoints | Per-user OIDC/ACL delegation (never superuser); read-only by default; out-of-band human approval required before mutating downstream systems | `WorkflowTriggered`, `DataAccessed` (user + doc/multimodal hash), `ApprovalRequested` → `HumanApproved`/`Rejected`, `DownstreamAction` |
| **`CodingEngineering`** | Coding & Software Engineering (e.g., Antigravity, Codex, Claude Code, Agents CLI) | Strict **5-Gate Cryptographic Spine** (Gate 0 Drafting → Gate 5 Seal) | Gate 0 read-only/draft-only; code writes & shell unlock only post-Gate-4 inside isolated worktree/sandbox/pod; independent Oracle verification | Full 5-Gate chain (`Intent` → `Audit` → `SpecFreeze` → `DAG` → `LockClaim` → `ProofCandidate` → `OracleVerdict` → `Sealed`) + SLSA v1 |
| **`AutonomousReasoning`** | Autonomous Reasoning / Custom (e.g., ADK `LlmAgent` with MCP & Memory Bank) | Open-ended goal loop bounded by policy invariants + risk-tiered HITL | Every MCP tool call and Memory Bank read/write mediated by Policy Proxy; explicit tool allowlist, max steps/cost caps, output schema validation | `GoalStarted`, `MemoryRead`/`Write` (BLAKE3 state hash), `ToolCallProposed` → `PolicyVerdict` → `ToolCallResult`, `OutputSchemaVerified` |
| **`DeterministicOrchestrator`** | Deterministic Orchestrator (e.g., ADK Workflow/Graph Agents, AxiomLedger `@coordinator`) | Fixed Sequential / Parallel / Loop / Graph execution | Topology frozen by BLAKE3 hash before run; zero LLM routing guesswork; hard loop/timeout caps enforced by `ledgerd`; cannot self-modify graph | `GraphFrozen`, `NodeDispatched`, `ParallelFanOut`/`Join`, `LoopIteration`, `LeaseExpire`, `Escalation` |
| **`SpecialistPeer`** | Specialist & Peer Agents (Local Sub-Agents & Remote A2A Peer Agents) | Delegated task contract with acceptance schema & SLA | `LocalSubAgent`: strict permission attenuation (subset of parent only). `RemotePeerA2A`: mTLS + verified Agent Card, strict DLP/schema boundary, opaque/untrusted peer | `DelegationSent`, `DelegationAccepted`, `PeerResultReceived` (peer signature + output hash), `ContractVerified` |

---

### Pillar 3: Invisible External Enforcement (Public Customer-Facing Pattern)

When an organization deploys a customer-facing agent (e.g., a Gemini chat bot on a public website backed by `axiumledger-server`):

1. **The public end user never sees or accesses AxiomLedger.**
2. **One-Time Internal Policy Freeze:** Internal engineers propose the agent's `ConversationalExternal` policy; an internal Admin/Security Lead approves it out-of-band in AxiomLedger Server, minting a scoped runtime credential.
3. **Invisible Millisecond Enforcement:** The Gemini agent has no direct network path or API keys to internal databases—every tool call routes through **AxiomLedger Server's Policy Gateway**, which:
   - Auto-allows safe, session-scoped reads and actions under policy caps with millisecond latency.
   - Hard-blocks prompt-injection attempts and disallowed tools before backend execution (`PolicyDenied` alert on `ledgerd`).
   - Holds high-risk actions (e.g., refunds above policy caps) in the **internal staff Approval Queue** (Control Plane UI / Slack / Zendesk) while giving the website customer a clean handoff message.
4. **Tamper-Evident Provenance:** Every allowed call, blocked attack, and internal staff approval is cryptographically chained on `ledgerd` without storing raw customer PII plaintext on-chain.

---

### Pillar 4: UX-First Security Balance

Security controls must remain effortless so users never bypass them:

1. **Built-In Presets:** End users select a one-word profile (`coding`, `automation`, `conversational`, `reasoning`, `orchestrator`, `peer`) rather than authoring raw policy JSON.
2. **1-Click Out-of-Band Approvals:** Approval cards appear in the Control Plane UI (desktop or phone) with plain-English summaries and diffs, backed by Passkey / Windows Hello / TouchID (Local) or SSO + WebAuthn (Server/Cloud).
3. **Progressive Friction:** Read-only queries, drafting, and safe in-policy actions have zero popups (silently audited in the background). Friction appears *only* at real trust boundaries (gates, external mutations, policy escalations).
4. **Drop-In Sidecar Onboarding:** Users keep their existing tools (`Claude Code`, `Codex`, `Antigravity`, `Gemini`, internal harnesses like `IAO`) and connect via a single setup step.

---

## 3. Consistency Across the Three Repositories

| Tier | Repository | Enforcement Plane | Human Approval Mechanism |
| :--- | :--- | :--- | :--- |
| **Local / Core** | `oakplume/axiumledger` | Local `ledgerd` + OS Sandbox + Local MCP/Policy Proxy | Encrypted Ed25519 key (Argon2id + ChaCha20-Poly1305) + OS TTY / Local Control Plane Passkey |
| **Self-Hosted Enterprise** | `oakplume/axiumledger-server` | Kubernetes `ledgerd` + mTLS Policy Gateway + Zero-Egress Oracle Pods | Corporate OIDC/SSO + WebAuthn / YubiKey + Cloud KMS + WORM Archive |
| **Managed SaaS** | `oakplume/axiumledger-cloud` | GCP Well-Architected per-tenant `axiumledger-server` stacks | Managed SSO/OIDC + WebAuthn + Per-Tenant Cloud KMS + GCS Bucket Lock |

---

## 4. Verification & Security Audit Baseline

All implementations against this ADR will be audited with objective `PASS` / `PARTIAL` / `FAIL` scorecards against:
1. **OWASP ASVS 4.0.3** (Level 2 baseline, Level 3 for Cryptography & Access Control)
2. **OWASP Top 10 for LLM Applications (2025)**
3. **NIST SSDF (SP 800-218)** and **SLSA v1.0**
