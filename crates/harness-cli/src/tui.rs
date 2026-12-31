//! Pure-Rust `btm`-style single-terminal dashboard (`axL tui`) combining verification velocity,
//! 5-stage pipeline checklist + keybinds, multiplexed ledger/oracle/agent streams, and guided prompt.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use ledger_core::{TaskState, TaskStatus, WorkflowPhase};
use ledger_proto::{Block, Tx};
use ledgerd::{LedgerClient, ProposeResponse};

use crate::config::LoadedConfig;
use crate::registry::{is_local_install, load_registry, ProjectRegistry};
use crate::wizard::{command_for_artifact, normalize_dragged_path, recommend_next_step};
use crate::wrap::{format_sessions_table, load_sessions, SessionEntry};
use crate::{execute_command_with_home, CliError, Command};

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_CYAN: &str = "\x1b[38;2;87;148;242m";
const ANSI_GREEN: &str = "\x1b[38;2;115;191;105m";
const ANSI_AMBER: &str = "\x1b[38;2;255;152;48m";
const ANSI_RED: &str = "\x1b[38;2;242;73;92m";
const ANSI_MUTED: &str = "\x1b[38;2;142;142;142m";

/// Snapshot fed into the pure [`render_tui_frame`] renderer.
#[derive(Debug, Clone)]
pub struct TuiSnapshot {
    pub project_name: String,
    pub project_index: usize,
    pub project_total: usize,
    pub agent_label: String,
    pub sandbox_label: String,
    pub install_label: &'static str,
    pub phase: Option<WorkflowPhase>,
    pub height: u64,
    pub tasks: Vec<TaskState>,
    pub blocks: Vec<Block>,
    pub sessions: Vec<SessionEntry>,
}

/// Renders one complete `btm`-style terminal dashboard frame (ANSI color or plain text).
pub fn render_tui_frame(snap: &TuiSnapshot, color: bool) -> String {
    let c = |code: &str, text: &str| {
        if color {
            format!("{code}{text}{ANSI_RESET}")
        } else {
            text.to_string()
        }
    };

    let rec = recommend_next_step(snap.phase);
    let mut out = String::new();

    // Header bar
    let header = format!(
        " axL v{} | Project: {} [{}/{}] | Stage: {} | Agent: {} ({}) | {} ",
        env!("CARGO_PKG_VERSION"),
        snap.project_name,
        snap.project_index,
        snap.project_total,
        rec.stage_label,
        snap.agent_label,
        snap.sandbox_label,
        snap.install_label,
    );
    out.push_str(&format!("{}\n", c(ANSI_CYAN, &header)));
    out.push_str(&format!("{}\n", "-".repeat(header.len().max(78))));

    // Top panes: Velocity & Tasks + Pipeline & Quick Actions
    let done_tasks = snap
        .tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Completed)
        .count();
    let total_tasks = snap.tasks.len();
    let pct = (done_tasks * 100).checked_div(total_tasks).unwrap_or(0);
    let spark = render_velocity_sparkline(&snap.blocks);
    let bar = render_progress_bar(pct, 12);
    let verified = snap
        .blocks
        .iter()
        .filter(|b| {
            matches!(
                b.tx,
                Tx::ProofVerified { .. } | Tx::ProofVerifiedWithMetrics { .. }
            )
        })
        .count();
    let rejected = snap
        .blocks
        .iter()
        .filter(|b| matches!(b.tx, Tx::ProofRejected { .. }))
        .count();

    let stage_idx = phase_to_stage_index(snap.phase);
    let stage_lines = [
        format_stage_line(1, "Plan", stage_idx, &c),
        format_stage_line(2, "Review", stage_idx, &c),
        format_stage_line(3, "Freeze", stage_idx, &c),
        format_stage_line(4, "Build", stage_idx, &c),
        format_stage_line(5, "Verify & Ship", stage_idx, &c),
    ];

    out.push_str(&format!(
        "{:<42} | {}\n",
        " Verification & Commit Velocity", " Pipeline & Quick Actions"
    ));
    out.push_str(&format!(" {:<41} | {}\n", spark, stage_lines[0]));
    out.push_str(&format!(
        " {:<41} | {}\n",
        format!(
            "Height: {:<6} Verified: {verified:<4} Rej: {rejected}",
            snap.height
        ),
        stage_lines[1]
    ));
    out.push_str(&format!(
        " {:<41} | {}\n",
        format!("Tasks: {pct:>3}% {bar} {done_tasks}/{total_tasks}"),
        stage_lines[2]
    ));
    out.push_str(&format!(
        " {:<41} | {}\n",
        format!("Active wrapped sessions: {}", count_running(&snap.sessions)),
        stage_lines[3]
    ));
    out.push_str(&format!(" {:<41} | {}\n", "", stage_lines[4]));
    out.push_str(&format!(
        " {}\n",
        c(
            ANSI_MUTED,
            "[a] Approve  [r] Refresh  [p] Projects  [w] Sessions  [?] Ask AI  [q] Quit"
        )
    ));
    out.push_str(&format!("{}\n", "-".repeat(78)));

    // Middle pane: Live App, Agent & Oracle Streams
    out.push_str(" Live App, Agent & Oracle Streams\n");
    if snap.blocks.is_empty() && snap.sessions.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            c(
                ANSI_MUTED,
                "[idle] waiting for ledger blocks or wrapped sessions..."
            )
        ));
    } else {
        for blk in snap.blocks.iter().rev().take(6).rev() {
            let (source, badge, badge_color, desc) = classify_block(&blk.tx);
            let hash_short = ledger_proto::block_hash(blk)
                .map(|h| short_hex(&h))
                .unwrap_or_else(|_| "--------".to_string());
            out.push_str(&format!(
                "  H{:<4} [{:<7}] {hash_short} {:<38} {}\n",
                blk.header.height,
                source,
                truncate(&desc, 38),
                c(badge_color, badge)
            ));
        }
        for sess in snap.sessions.iter().rev().take(3) {
            let badge_color = if sess.status == "running" {
                ANSI_GREEN
            } else {
                ANSI_MUTED
            };
            out.push_str(&format!(
                "  LIVE  [{:<7}] {:<8} {:<38} {}\n",
                truncate(&sess.harness, 7),
                truncate(&sess.id, 8),
                truncate(&sess.worktree.display().to_string(), 38),
                c(
                    badge_color,
                    &format!("[{}]", sess.status.to_ascii_uppercase())
                )
            ));
        }
    }
    out.push_str(&format!("{}\n", "-".repeat(78)));

    // Bottom pane: Interactive Workspace & Guided Next Step
    out.push_str(" Interactive Workspace & Guided Next Step\n");
    out.push_str(&format!("  * Next Step: {}\n", rec.prompt));
    out.push_str(&format!(
        "  {}\n",
        c(ANSI_CYAN, &format!("axL ({}) >", snap.project_name))
    ));
    out
}

/// Runs `axL tui` (single snapshot with `--once`, or interactive command loop otherwise).
pub fn run_tui<R: BufRead, W: Write>(
    axl_home: &Path,
    cfg: Option<&LoadedConfig>,
    once: bool,
    plain: bool,
    reader: &mut R,
    out: &mut W,
) -> Result<(), CliError> {
    run_tui_with_key_mode(axl_home, cfg, once, plain, false, reader, out)
}

/// Runs `axL tui` with explicit plaintext-key opt-in forwarding for Gate 1 drag/paste intake.
pub(crate) fn run_tui_with_key_mode<R: BufRead, W: Write>(
    axl_home: &Path,
    cfg: Option<&LoadedConfig>,
    once: bool,
    plain: bool,
    allow_plaintext_key: bool,
    reader: &mut R,
    out: &mut W,
) -> Result<(), CliError> {
    let color = !plain;
    let exe_path = std::env::current_exe().unwrap_or_default();
    let install_label = if is_local_install(&exe_path) {
        "Local CLI"
    } else {
        "Global CLI"
    };

    loop {
        let registry = load_registry(axl_home)?;
        let sessions = load_sessions(axl_home)?.sessions;
        let snap = build_snapshot(&registry, cfg, sessions, install_label);
        write!(out, "{}", render_tui_frame(&snap, color))?;
        out.flush()?;
        if once {
            break;
        }
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 {
            break;
        }
        let cmd = line.trim();
        match cmd {
            "q" | "quit" | "exit" => break,
            "p" | "projects" => {
                writeln!(out, "{}", crate::registry::format_projects_table(&registry))?;
            }
            "w" | "sessions" | "ps" => {
                let sreg = load_sessions(axl_home)?;
                writeln!(out, "{}", format_sessions_table(&sreg))?;
            }
            "a" | "next" => {
                let rec = recommend_next_step(snap.phase);
                writeln!(out, "Suggested: {}", rec.suggested_command)?;
            }
            _ if cmd.starts_with('?') || cmd.starts_with("ask ") => {
                writeln!(
                    out,
                    "Tip: query the live Control Plane assistant via `POST /api/v1/assistant` or run `axL doctor`."
                )?;
            }
            "" | "r" | "refresh" => {}
            other => {
                let normalized = normalize_dragged_path(other);
                let maybe_path = Path::new(&normalized);
                if maybe_path.is_file() {
                    if snap.phase == Some(WorkflowPhase::Uninitialized) && cfg.is_some() {
                        submit_intent_in_tui(
                            axl_home,
                            cfg,
                            maybe_path.to_path_buf(),
                            allow_plaintext_key,
                            out,
                        )?;
                    } else {
                        writeln!(out, "Selected artifact: {normalized}")?;
                        writeln!(
                            out,
                            "Run `{}` to apply it.",
                            command_for_artifact(snap.phase, &normalized)
                        )?;
                    }
                } else if snap.phase == Some(WorkflowPhase::Uninitialized)
                    && (other.contains(' ') || other.len() > 12)
                {
                    writeln!(
                        out,
                        "Goal noted. Save it to intent.md or drag/paste a file path to submit Gate 1."
                    )?;
                    writeln!(out, "Suggested: axL submit-intent --file intent.md")?;
                } else {
                    writeln!(
                        out,
                        "Unknown TUI action '{other}'. Use a, r, p, w, ?, or q."
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn submit_intent_in_tui<W: Write>(
    axl_home: &Path,
    cfg: Option<&LoadedConfig>,
    file: PathBuf,
    allow_plaintext_key: bool,
    out: &mut W,
) -> Result<(), CliError> {
    let stop = AtomicBool::new(false);
    let result = execute_command_with_home(
        Command::SubmitIntent {
            file: file.clone(),
            key: None,
            auditor_pubkey: None,
            oracle_pubkey: None,
            coordinator_pubkey: None,
            propose_addr: None,
        },
        cfg,
        allow_plaintext_key,
        axl_home,
        &stop,
        out,
    );
    match result {
        Ok(()) => writeln!(out, "Submitted Gate 1 intent from {}", file.display())?,
        Err(err) => writeln!(out, "Failed to submit intent '{}': {err}", file.display())?,
    }
    Ok(())
}

fn build_snapshot(
    registry: &ProjectRegistry,
    cfg: Option<&LoadedConfig>,
    sessions: Vec<SessionEntry>,
    install_label: &'static str,
) -> TuiSnapshot {
    let active = registry.active_project();
    let (project_index, project_total) = registry.active_position().unwrap_or((1, 1));
    let project_name = active
        .map(|p| p.name.clone())
        .or_else(|| {
            cfg.and_then(|c| c.root_dir.file_name())
                .and_then(|n| n.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "default".to_string());
    let agent_label = active
        .and_then(|p| p.agent_preset.clone())
        .unwrap_or_else(|| "unset".to_string());
    let sandbox_label = active
        .and_then(|p| p.sandbox.clone())
        .unwrap_or_else(|| "none".to_string());

    let (phase, height, tasks, blocks) = cfg
        .and_then(|c| LedgerClient::connect(&c.config.propose_addr).ok())
        .map(|client| {
            let state = match client.get_state().ok() {
                Some(ProposeResponse::StateSnapshot {
                    phase,
                    height,
                    tasks,
                    ..
                }) => (Some(phase), height, tasks),
                _ => (None, 0, Vec::new()),
            };
            let blocks = client.get_blocks(0).unwrap_or_default();
            (state.0, state.1, state.2, blocks)
        })
        .unwrap_or((None, 0, Vec::new(), Vec::new()));

    TuiSnapshot {
        project_name,
        project_index,
        project_total,
        agent_label,
        sandbox_label,
        install_label,
        phase,
        height,
        tasks,
        blocks,
        sessions,
    }
}

fn render_velocity_sparkline(blocks: &[Block]) -> String {
    const BARS: &[char] = &['_', '.', ':', '-', '=', '+', '*', '#'];
    if blocks.is_empty() {
        return "Velocity: [................] (no blocks)".to_string();
    }
    let window: Vec<char> = blocks
        .iter()
        .rev()
        .take(16)
        .rev()
        .map(|b| match b.tx {
            Tx::ProofVerified { .. } | Tx::ProofVerifiedWithMetrics { .. } => BARS[7],
            Tx::ProofCandidate { .. } => BARS[5],
            Tx::ProofRejected { .. } => BARS[2],
            Tx::LockClaim { .. } => BARS[4],
            Tx::BlueprintConfirmed { .. } | Tx::DagConfirmed { .. } => BARS[6],
            _ => BARS[3],
        })
        .collect();
    let s: String = window.into_iter().collect();
    format!("Velocity: [{s:<16}] ({} blocks)", blocks.len())
}

fn render_progress_bar(pct: usize, width: usize) -> String {
    let filled = (pct.min(100) * width) / 100;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "#".repeat(filled), "-".repeat(empty))
}

fn phase_to_stage_index(phase: Option<WorkflowPhase>) -> usize {
    match phase {
        None => 0,
        Some(WorkflowPhase::Uninitialized) => 1,
        Some(WorkflowPhase::AwaitingBlueprintAudit | WorkflowPhase::AwaitingBlueprintRevision) => 2,
        Some(WorkflowPhase::AwaitingBlueprintConfirm | WorkflowPhase::AwaitingDagConfirm) => 3,
        Some(WorkflowPhase::AutonomousExecution) => 4,
        Some(WorkflowPhase::AwaitingExternalVerification | WorkflowPhase::AwaitingSeal) => 5,
        Some(WorkflowPhase::Sealed) => 6,
    }
}

fn format_stage_line(
    num: usize,
    label: &str,
    active_stage: usize,
    colorize: &dyn Fn(&str, &str) -> String,
) -> String {
    if active_stage > num {
        colorize(ANSI_GREEN, &format!("[x] {num}. {label}"))
    } else if active_stage == num {
        colorize(ANSI_CYAN, &format!("[*] {num}. {label} [active]"))
    } else {
        colorize(ANSI_MUTED, &format!("[ ] {num}. {label}"))
    }
}

fn classify_block(tx: &Tx) -> (&'static str, &'static str, &'static str, String) {
    match tx {
        Tx::IntentSubmitted { .. } => (
            "ledgerd",
            "[PLAN]",
            ANSI_CYAN,
            "Gate 1: Intent submitted".to_string(),
        ),
        Tx::BlueprintValidated { .. } => (
            "auditor",
            "[PASS]",
            ANSI_GREEN,
            "Gate 2: Blueprint validated".to_string(),
        ),
        Tx::BlueprintConfirmed { .. } => (
            "ledgerd",
            "[LOCKED]",
            ANSI_AMBER,
            "Gate 3: Blueprint frozen".to_string(),
        ),
        Tx::DagConfirmed { tasks, .. } => (
            "ledgerd",
            "[READY]",
            ANSI_CYAN,
            format!("Gate 4: DAG confirmed ({} tasks)", tasks.len()),
        ),
        Tx::LockClaim { task_id, .. } => (
            "swarm",
            "[LOCKED]",
            ANSI_AMBER,
            format!("Claimed task {task_id}"),
        ),
        Tx::ProofCandidate { task_id, .. } => (
            "agent",
            "[CHECK]",
            ANSI_CYAN,
            format!("Candidate submitted for {task_id}"),
        ),
        Tx::ProofVerified { task_id, .. } => (
            "oracle",
            "[PASS]",
            ANSI_GREEN,
            format!("Verified {task_id}"),
        ),
        Tx::ProofVerifiedWithMetrics { task_id, .. } => (
            "oracle",
            "[PASS]",
            ANSI_GREEN,
            format!("Verified {task_id} (+metrics)"),
        ),
        Tx::ProofRejected { task_id, .. } => {
            ("oracle", "[FAIL]", ANSI_RED, format!("Rejected {task_id}"))
        }
        Tx::WorkVerified { .. } => (
            "ledgerd",
            "[PASS]",
            ANSI_GREEN,
            "Gate 5a: Work verified".to_string(),
        ),
        Tx::BlueprintSealed { .. } => (
            "ledgerd",
            "[SEALED]",
            ANSI_GREEN,
            "Gate 5b: Ledger sealed".to_string(),
        ),
        _ => (
            "ledgerd",
            "[INFO]",
            ANSI_MUTED,
            format!("{tx:?}").chars().take(38).collect(),
        ),
    }
}

fn count_running(sessions: &[SessionEntry]) -> usize {
    sessions.iter().filter(|s| s.status == "running").count()
}

fn short_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(8);
    for b in &bytes[..4] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}
