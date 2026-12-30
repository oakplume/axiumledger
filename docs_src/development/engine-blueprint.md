# Agent-native language & batched drafting engine blueprint

Distilled architecture specification synthesized from design planning for combining **AxiomLedger** (trustless control plane) with an **agent-native Canonical IR compiler**, **batched local `llama-server` drafting** (data plane), and a **compiler-guided SFT/GRPO flywheel**.

:::{note}
This document captures the target architecture and execution sequence without duplicating the source 53-page planning transcript. All code-bearing tasks in `verus-harness` remain governed by `AGENTS.md` (Policy Q1 v1.0).
:::

## 1. Control plane vs. data plane

Keep the cryptographic ledger strictly off the GPU hot path. Batch drafting, deterministic CPU checks, and micro-benchmark tournaments run in memory inside the task worktree; only winning artifacts and escalations commit to the ledger.

- **Control plane (AxiomLedger):** Owns the frozen Gate 3 manifest, Gate 4 DAG, ACID CAS task locks (`expected_prev_hash == tip_hash`), Ed25519 identity, and immutable replayable `.ledger` history.
- **Data plane (drafting & verification engine):** Stateless worker pool pulling ready DAG nodes, saturating `llama-server` slots with dynamic grammar masks, running parallel CPU verifiers, and returning a single verified, benchmarked candidate per node completion.

### Current codebase alignment

| Capability | Status in `verus-harness` | Planned delta |
| --- | --- | --- |
| Pluggable verifier CLI | **Exists:** `verus-oracle --verify-cmd` / `--verify-arg` (`crates/verus-oracle/src/cli.rs`) | Add explicit solver fuel (`--rlimit` / Z3 timeout), optional holdout/mutation/vacuity hooks, and benchmark metadata on `ProofVerified`. |
| Subprocess timeout | **Exists:** `run_cmd_with_timeout` (`crates/verus-oracle/src/audit.rs`) | Reuse for compiler/Z3/fuzzer invocations. |
| Evidence export | **Exists:** `axiomledger export-evidence` (`crates/harness-cli/src/lib.rs`) | Add read-only `axiomledger export-traces` dumping `(frozen_specs, rejected_diff, oracle_diagnostic, verified_diff)` JSONL for SFT/GRPO. |
| Pre-gate artifacts | Minimal `dag.json` (`id`, `target_module`, `depends_on`); Markdown `intent.md` & `audit.md` | Upgrade `blueprint`, `spec`, `dag`, and `audit` to typed `serde` schemas + deterministic CPU pre-auditor. |
| Batched local drafter | Not started (deferred until tuned models exist) | Build thin Rust `axiom-drafter` client for `--worker-cmd` targeting persistent `llama-server`. |
| Memoization cache | Not started | Content-addressed cache keyed by `(spec_hash, input_types, effect_row, dependency_hashes)`. |

## 2. Build sequence

1. **Prep AxiomLedger (minimal upgrades in this repo):**
   - Implement `axiomledger export-traces` (read-only replay from Block 0 to JSONL).
   - Extend `verus-oracle` with solver fuel bounds, optional holdout/mutation/vacuity hooks, and benchmark metadata on `ProofVerified`.
   - Introduce typed pre-gate schemas (`blueprint`, `spec`, `dag`, `audit`) and a deterministic CPU pre-auditor.
   - Defer `axiom-drafter` until tuned local models exist.
2. **Build the agent-native language (separate repo, driven by AxiomLedger):**
   - Freeze each interface before fanning out parallel workers.
   - Start by emitting **Rust source** (or plain C / LLVM IR) to avoid stalling on `melior` / MLIR 23 C-API segfaults; swap in MLIR (`scf` + `linalg`) once the core verifier and repair loop are solid.
3. **Bootstrap & fine-tune local models:**
   - Use a frontier teacher to generate **5,000–15,000** synthetic tasks spanning core primitives (~30% compiler-repair traces), hard-filtered through the compiler, Z3 verifier, and Phase 1 oracle interpreter.
   - Cold-start SFT with Unsloth QLoRA (3B ~3.5 GB VRAM, 7B ~5 GB VRAM), then compiler-guided GRPO (4–8 rollouts per prompt).
   - Tiered deterministic GRPO reward: `+0.2` valid canonical AST/parse, `+0.3` passes type/linear/effect checks, `+0.5` passes Z3 shape/termination & oracle tests, `-0.2` bloated token length or unused variables.
   - Target models: fast drafter (`Qwen2.5-1.5B` or `Qwen3-0.6B`) + local escalation model (`Qwen3.5-4B`). Export to `Q4_K_M` / `UD-Q4_K_XL` GGUF.
4. **Run real projects & close the flywheel:**
   - Serve tuned GGUFs from one persistent `llama-server`, plug `axiom-drafter` into `axiomledger up --workers 4 --worker-cmd axiom-drafter`, and point `verus-oracle --verify-cmd` at the language compiler + Z3 verifier.
   - Periodically run `axiomledger export-traces` on sealed `.ledger` logs for offline LoRA/GRPO updates.

## 3. Canonical IR & agent-native language scope

### Core design principles

- **One canonical form:** Zero syntactic sugar, no hidden macros, no implicit conversions, no whitespace sensitivity. Source of truth is a canonical graph IR / content-addressed AST.
- **Radical locality:** Every signature declares types and exact side effects (`needs { clock, rng, fs }`). No ambient globals, no deep inheritance, no LSP dependency to understand one module.
- **Compile-time verification:** Refinement types, linear/affine ownership (unique buffers lowered to in-place mutation without GC), and compiler-enforced contracts.
- **Machine-native diagnostics:** Emit structured data with `(error_code, node_id, expected, found, suggested_patch)` via one unified CLI (`verify --format=json`, `build`).
- **Paradigm mix:** Value-oriented, data-oriented (Struct-of-Arrays for SIMD/tensor bridge), pure-by-default. Static dataflow DAGs (cycles only via explicit `delay` nodes) for outer concurrency; scoped, cancellation-safe structured async inside leaf I/O nodes only.

### Control flow (4 rules)

1. **Zero hidden jumps:** No exceptions (`try`/`catch`/`throw`); all failures are explicit `Result` values or typed effects.
2. **Everything is an expression:** Exhaustive `match` where every arm returns the same type.
3. **SSA loop-carried state:** `for item in slice carry (acc = init) -> T { ... continue(next) ... break(val) } else { ... }`. No mutating external accumulators.
4. **Type-tracked termination:** Bounded `for` loops terminate structurally; unbounded `loop` / `while` must declare `needs { diverge }` or supply a provable `max_steps(N)` bound with `on_exhausted { ... }`.

### Core AST & 5-phase compiler roadmap

Initial ~10–12 core nodes: `Struct`, `Enum`, `Match`, `ForCarry`, `LoopBounded`, `TensorOp`, `EffectCall`, `FnDef` (with `serde` + `postcard` or Cap'n Proto canonical serialization).

| Phase | Deliverable | Notes |
| --- | --- | --- |
| 1 | Canonical IR + ~300-line tree-walk oracle interpreter | Ground truth for differential fuzzing later backends. |
| 2 | Bidirectional type checker, linear/affine pass, effect-row checker, JSON diagnostics | Build before codegen; enforce strict move/consumption rules. |
| 3 | Z3 shape/bounds/`max_steps` verifier | Extract SAT counterexamples (e.g., `M = 0, idx = 5`) into structured diagnostics. |
| 4 | Multi-target lowering | Rust/C/LLVM IR first; later MLIR `scf.for`/`scf.if`/`linalg` + One-Shot Bufferization (`melior`). Target Rust, WASM/WASI, native x86-64/ARM64. |
| 5 | Static dataflow runtime | TLA+ spec for deadlock freedom/bounded memory/confluence, then ~500 lines Rust lock-free ring buffers. |

### Four-layer formalization

1. **Core calculus (`Γ; Δ ⊢ e : τ | ϵ`):** Progress, preservation, in-place mutation soundness — Lean 4 or Rocq (prototype in PLT Redex) after IR stops changing.
2. **Concurrency / dataflow:** Deadlock freedom, bounded memory, confluence — TLA+ + graph theory.
3. **User contracts:** Tensor shapes, bounds, `max_steps` termination — Z3 / cvc5 SMT.
4. **Backend lowering:** Per-program semantic equivalence — translation validation (Alive2, Lean-MLIR).

## 4. Separated pre-gate pipeline & typed schemas (Gates 1–4)

Eliminate impossible specs and weak postconditions before GPU time is spent:

1. **Spec drafter (`@spec-author`):** Drafts subsystem `specs/` and `dag.json` from `intent.md` + learned primitives.
2. **Deterministic pre-auditor (CPU, zero-LLM):** Checks DAG acyclicity, cross-module type/effect alignment, and Z3 satisfiability/vacuity (`requires` satisfiable). Returns typed pass/fail JSON.
3. **Adversarial pre-auditor (`@spec-auditor`):** Fresh context (no drafter CoT); hunts reward-hacking loopholes and missing coverage against `intent.md`.
4. **Human Gate 3/4 signer:** Reviews a deterministically rendered 1-page executive summary and signs `confirm-blueprint` / `confirm-dag`.
5. **Blind orchestrator (`@coordinator`):** Wakes only after Gate 4 is signed.

### Four strict schemas

- **`blueprint`:** `project_id`, `version`, `intent_hash` (BLAKE3 of `intent.md`), `subsystems` (crates + explicit cross-boundary interfaces), `global_invariants` (e.g., `no_unsafe`, `no_heap_alloc_in_hot_path`, `max_latency_ms`), `frozen_manifest` (sorted `Vec<{ path, blake3 }>`).
- **`spec`:** `module_id`, `subsystem_id`, `signature` (typed inputs/outputs + `effect_row`), `requires` (Z3 preconditions, satisfiability-checked), `ensures` (Z3 postconditions, non-vacuity-checked), `termination_measure`, `holdout_properties` (hidden from drafter).
- **`dag`:** Extends `TaskNode { id, target_module, depends_on }` with `spec_hash`, optional `isomorphism_group`, `tier_hint` (`1.5b_batched` / `4b_local` / `frontier` + initial `k`), and `fuel_cap` (max repair rounds, token budget, Z3 `--rlimit`).
- **`audit`:** `verdict` (`PASS` | `REJECT`), `deterministic_checks` (DAG acyclicity, type/effect alignment, Z3 satisfiability), `intent_coverage` (1:1 `intent.md` -> `spec_id`), `loophole_findings` (`{ spec_id, severity, cheat_example, required_fix }`).

## 5. Anti-hallucination & anti-bypass gates

- **Scope-aware constrained decoding:** Inject exact in-scope symbols, struct fields, types, and declared effects into the per-request GBNF / `llguidance` mask.
- **Cryptographic privilege separation:** Frozen contracts/tests are read-only; drafter writes only the target implementation AST node. Hard-reject `assume`, `unsafe`, `todo!`, `panic!`, and unauthorized `#[allow(...)]` / `#[verus::trusted]` / `#[verifier::external]`.
- **Anti-reward-hacking gates:** Hidden holdout tests, property-based fuzzing against the Phase 1 oracle, Z3 precondition vacuity checks, mutation checks, and zero-trust WASI/Wasmtime or seccomp execution respecting `needs { ... }`.
- **Deterministic replay & provenance:** Record model weight hash, sampler seed, GBNF grammar hash, and compiler/Z3 version alongside committed nodes.

## 6. Local hardware & `llama-server` targets

Compile-time-only batched Best-of-N verification (`k = 4` candidates per worktree, zero CPU-GPU sync overhead) outperforms mid-stream aborting for terse 50–150 token IR nodes.

### Baseline launch command (6 GB GTX 1660 / Turing)

Reserve ~1.0 GB for WDDM/CUDA graphs/scratchpad (`-b 512 -ub 256`), leaving ~5.0 GB usable VRAM:

```bash
llama-server \
  -m qwen3-0.6b-custom-Q4_K_M.gguf \
  -ngl 99 \
  -c 65536 \
  -np 16 \
  -fa on \
  -ctk q8_0 -ctv q8_0 \
  -b 512 -ub 256 \
  --cache-reuse 256
```

| Model | Layers / KV heads / dim | `q8_0` KV / token | Q4 weights | Practical ceiling (6 GB) |
| --- | --- | --- | --- | --- |
| `Qwen3-0.6B` | 28 / 8 / 128 | 56 KiB | ~0.4 GB | `-c 65536`, `-np 16` (4,096 tok/slot) |
| `Qwen2.5-1.5B` | 28 / 2 / 128 | 14 KiB | ~0.95 GB | `-c 131072`, `-np 32` (compute peaks ~8–16) |
| `Qwen3-1.7B` | 28 / 8 / 128 | 56 KiB | ~1.1 GB | `-c 65536`, `-np 16` (4,096 tok/slot) |

### RTX 3070 (8 GB, 448 GB/s, Ampere Tensor Cores)

- **Dual-model residency:** ~7.0 GB usable VRAM holds `1.5B` drafter (~0.95 GB) **and** `4B` escalation model (~2.8 GB) simultaneously (~3.75 GB total), leaving ~3.25 GB for shared `q8_0` KV caches (zero-reload escalation).
- **Concurrency & tuning:** Comfortably runs `-np 16` to `-np 32` (4–8 parallel worktrees × 4 candidates each) plus native BF16 local QLoRA.
- **Tiered routing:** Attempt 0–1 -> `model: "drafter-1.5b"` (`k = 4`); Attempt 2+ (after `ProofRejected`) -> `model: "escalate-4b"`, then frontier fallback only for stubborn nodes.

## 7. Benchmarking & compounding flywheel

### Apples-to-apples metrics (not raw `tok/s`)

1. **Seconds per Passing Solution (SPPS) / verified nodes per hour** (prefill + decode + verify + retries + escalations).
2. **First-pass verification rate** (Pass@1 vs. Batched Pass@4).
3. **Escalation rate (%)** (`1.5B` -> `4B` -> frontier; >20% triggers another GRPO pass).
4. **Cost & energy per verified node** (Wh via `nvidia-smi` + API spend).
5. **Runtime performance** of winning candidates from the micro-benchmark tournament.

Run clean A/B benchmarks by cloning one post-Gate-4 repo state across three runs (pure frontier, single-stream local, hybrid batched) and diffing the sealed `.ledger` logs.

### Scaling (500+ files / 60k+ LOC) & compounding loops

- **Subsystem DAGs:** Split into ~8–10 decoupled crates (~50 nodes each) and freeze cross-crate trait boundaries first.
- **Incremental `oracle` verification:** Verify only the target crate against cached dependency artifacts / `sccache`.
- **Content-addressed memoization:** Cache verified IR by `(spec_hash, input_types, effect_row, dependency_hashes)`.
- **Four compounding loops:**
  1. **Automated library learning (Stitch / LILO):** Offline AST compression mining recurring verified subtrees into standard-library primitives added to the GBNF mask.
  2. **Structural isomorphism folding:** Cluster isomorphic DAG nodes; verify one generic template and stamp out concrete modules on CPU with zero GPU tokens.
  3. **Proof & tactic mining:** Harvest recurring Z3 invariants / Verus lemmas from `ProofVerified` blocks into the frozen prefix.
  4. **GRPO weight flywheel (`k` shrinking):** As Pass@1 passes 90% per node class, shrink `k` (`4 -> 2 -> 1`), multiplying parallel worktrees on the same `-np 16` pool.
