---
html_theme.sidebar_secondary.remove: true
---

# AxiomLedger documentation

**Version:** 0.1.0

Local-first autonomous software development harness powered by an append-only cryptographic ledger, deterministic 5-Gate workflow control, and fresh-context Verus verification.

AxiomLedger (`verus-harness`) replaces fragile chat-based agent coordination and mutable task databases with a single-writer, Ed25519-signed binary ledger. Every DAG task lock, handoff note, proof candidate, and phase gate is deterministically replayed from Block 0, while parallel workers execute in isolated `git worktree`s and an independent verification oracle enforces frozen specifications with zero trusted-boundary escapes.

:::{note}
AxiomLedger runs entirely on local machines and local Git repositories. No cloud service, SQL database, or external schema compiler is required.
:::

::::{grid} 1 1 2 2
:gutter: 4
:class-container: landing-grid

:::{grid-item-card}
:class-header: sd-text-left

```{image} _static/start.svg
:class: landing-icon
:alt: Getting started icon
```

## Getting started

Build the Rust workspace, generate Ed25519 role keys, start the local daemons, and complete your first end-to-end 5-Gate ledger run.

+++
```{button-ref} getting_started/index
:color: secondary
:expand:

To the getting started guides
```
:::

:::{grid-item-card}
:class-header: sd-text-left

```{image} _static/guide.svg
:class: landing-icon
:alt: User guide icon
```

## User guide

Learn how the 5-Gate spine, frozen spec verification, and worker bridge work, plus step-by-step setup guides for Codex, Antigravity, Antigravity Swarm, and OpenCode local models.

+++
```{button-ref} user_guide/index
:color: secondary
:expand:

To the user guide
```
:::

:::{grid-item-card}
:class-header: sd-text-left

```{image} _static/reference.svg
:class: landing-icon
:alt: CLI and API reference icon
```

## CLI & API reference

Exact command-line flags, subcommands, environment variables, wire protocol types, and state-machine invariants across all six workspace crates.

+++
```{button-ref} reference/index
:color: secondary
:expand:

To the CLI & API reference
```
:::

:::{grid-item-card}
:class-header: sd-text-left

```{image} _static/develop.svg
:class: landing-icon
:alt: Developer guide icon
```

## Developer guide

Architecture invariants, Policy Q1 quality gates, clean-room binary verification, and instructions for building this documentation locally.

+++
```{button-ref} development/index
:color: secondary
:expand:

To the developer guide
```
:::

::::

## Reading locally

Every documentation page is authored in MyST Markdown under `docs/` so it can be read directly on GitHub or built as a static HTML site with Sphinx and the PyData Sphinx Theme. See {doc}`development/documentation` for local build commands.

```{toctree}
:maxdepth: 2
:hidden:

getting_started/index
user_guide/index
reference/index
development/index
```
