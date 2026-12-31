//! Pure-Rust `bottom` (`btm`)–style multi-pane terminal GUI (`axL tui`) with cyan box borders,
//! braille dot-matrix telemetry graphs, blue active-row highlights, workspace tabs, and built-in
//! `init`, `up`, `stop`, project switching, harness/model selection, and Gate 1–5 controls.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use ledger_core::{TaskState, TaskStatus, WorkflowPhase};
use ledger_proto::{Block, Tx};
use ledgerd::{LedgerClient, ProposeResponse};
use swarm_runtime::{SandboxMode, WorkerPreset};

use crate::config::LoadedConfig;
use crate::crypto::prompt_new_passphrase_tty;
use crate::events::{
    find_active_event, next_source_filter, read_events, record_event, EventRecord, LogLevel,
};
use crate::registry::{
    is_local_install, load_registry, save_registry, ProjectEntry, ProjectRegistry,
};
use crate::supervisor::{run_up, UpOptions};
use crate::wizard::{
    command_for_artifact, discover_project_config, init_project_from_wizard,
    normalize_dragged_path, prompt_for_harness_and_model, prompt_for_project, recommend_next_step,
    recommended_command_for_project, HARNESS_CHOICES,
};
use crate::wrap::{
    build_wrap_plan, detect_installed_harnesses, execute_wrap_plan, format_sessions_table,
    load_sessions, HarnessKind, SessionEntry, WrapOptions,
};
use crate::{execute_command_with_home, CliError, Command};

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_CLEAR: &str = "\x1b[2J\x1b[H";
const ANSI_BORDER: &str = "\x1b[38;2;102;217;239m";
const ANSI_HEADER_BG: &str = "\x1b[48;2;45;140;160;38;2;12;20;24m";
const ANSI_SELECT: &str = "\x1b[48;2;0;135;255;38;2;255;255;255m";
const ANSI_PURPLE: &str = "\x1b[38;2;174;129;255m";
const ANSI_AMBER: &str = "\x1b[38;2;255;209;102m";
const ANSI_GREEN: &str = "\x1b[38;2;115;191;105m";
const ANSI_RED: &str = "\x1b[38;2;242;73;92m";
const ANSI_CYAN: &str = "\x1b[38;2;102;217;239m";
const ANSI_MUTED: &str = "\x1b[38;2;130;148;158m";

const TOTAL_WIDTH: usize = 96;
const LEFT_WIDE: usize = 66;
const RIGHT_NARROW: usize = 29;
const LEFT_HALF: usize = 46;
const RIGHT_HALF: usize = 49;

/// Active workspace tab shown in the top bar (mirrors `1 2 3 4` in `btm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuiTab {
    #[default]
    Dashboard,
    Projects,
    Harnesses,
    Streams,
    Logs,
    Gates,
}

impl TuiTab {
    fn index(self) -> usize {
        match self {
            Self::Dashboard => 1,
            Self::Projects => 2,
            Self::Harnesses => 3,
            Self::Streams => 4,
            Self::Logs => 5,
            Self::Gates => 6,
        }
    }
}

/// Thread-safe ring buffer writer used to capture `supervisor::run_up` and GUI events for `[5:Logs]`.
#[derive(Debug, Clone, Default)]
pub(crate) struct LogBufferWriter {
    lines: Arc<Mutex<Vec<String>>>,
    partial: String,
}

impl LogBufferWriter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn push_event(&self, level: &str, msg: &str) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() % 86_400)
            .unwrap_or(0);
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        self.push_line(format!("[{h:02}:{m:02}:{s:02}] [{level}] {msg}"));
    }

    fn push_line(&self, line: String) {
        if let Ok(mut guard) = self.lines.lock() {
            guard.push(line);
            if guard.len() > 200 {
                let overflow = guard.len() - 200;
                guard.drain(0..overflow);
            }
        }
    }

    fn snapshot(&self) -> Vec<String> {
        self.lines.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Write for LogBufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        self.partial.push_str(&text);
        while let Some(pos) = self.partial.find('\n') {
            let line = self.partial[..pos].trim_end_matches('\r').to_string();
            self.partial.drain(..=pos);
            if !line.trim().is_empty() {
                self.push_line(line);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.partial.trim().is_empty() {
            let line = self.partial.trim_end_matches('\r').to_string();
            self.partial.clear();
            self.push_line(line);
        }
        Ok(())
    }
}

/// Snapshot fed into the pure [`render_tui_frame`] renderer.
#[derive(Debug, Clone)]
pub struct TuiSnapshot {
    pub project_name: String,
    pub project_index: usize,
    pub project_total: usize,
    pub agent_label: String,
    pub model_label: String,
    pub sandbox_label: String,
    pub install_label: &'static str,
    pub is_initialized: bool,
    pub daemon_running: bool,
    pub phase: Option<WorkflowPhase>,
    pub height: u64,
    pub tasks: Vec<TaskState>,
    pub blocks: Vec<Block>,
    pub sessions: Vec<SessionEntry>,
    pub projects: Vec<ProjectEntry>,
    pub active_project: Option<String>,
    pub installed_harnesses: Vec<String>,
    pub active_tab: TuiTab,
    pub status_line: Option<String>,
    pub logs: Vec<String>,
    pub log_level: LogLevel,
    pub log_source: Option<String>,
    pub active_event: Option<String>,
}

struct ManagedSupervisor {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl ManagedSupervisor {
    fn stop_and_join(self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.handle.join();
    }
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

    let mut out = String::new();
    let rec = recommend_next_step(snap.phase);

    // Top bar (styled like the cyan bar in `btm`).
    let tab_labels = [
        (1, "Dash"),
        (2, "Proj"),
        (3, "Harn"),
        (4, "Strm"),
        (5, "Logs"),
        (6, "Gates"),
    ];
    let mut tabs = String::new();
    for (idx, name) in tab_labels {
        if snap.active_tab.index() == idx {
            tabs.push_str(&format!("[{idx}:{name}] "));
        } else {
            tabs.push_str(&format!("{idx}:{name} "));
        }
    }
    let state_badge = if !snap.is_initialized {
        "UNINIT"
    } else if snap.daemon_running {
        "ONLINE"
    } else {
        "OFFLINE"
    };
    let bar_text = format!(
        " {tabs}| {} [{}/{}] | {state_badge} | H:{} ",
        truncate(&snap.project_name, 14),
        snap.project_index,
        snap.project_total,
        snap.height,
    );
    out.push_str(&format!(
        "{}\n",
        c(ANSI_HEADER_BG, &pad_to(&bar_text, TOTAL_WIDTH))
    ));

    match snap.active_tab {
        TuiTab::Dashboard => render_dashboard_panes(snap, &c, &mut out),
        TuiTab::Projects => render_projects_tab(snap, &c, &mut out),
        TuiTab::Harnesses => render_harnesses_tab(snap, &c, &mut out),
        TuiTab::Streams => render_streams_tab(snap, &c, &mut out),
        TuiTab::Logs => render_logs_tab(snap, &c, &mut out),
        TuiTab::Gates => render_gates_tab(snap, &c, &mut out),
    }

    // Bottom command / action dock (everything accessible inside the GUI).
    let dock_title = format!(
        " axL ({}) — {} ",
        truncate(&snap.project_name, 18),
        if snap.is_initialized {
            rec.stage_label
        } else {
            "Not Initialized"
        }
    );
    out.push_str(&format!("{}\n", box_top(&dock_title, TOTAL_WIDTH, &c)));
    if let Some(msg) = &snap.status_line {
        out.push_str(&format!(
            "{}\n",
            box_line(
                &c(ANSI_AMBER, &truncate(&format!("* {msg}"), TOTAL_WIDTH - 4)),
                TOTAL_WIDTH,
                &c
            )
        ));
    } else {
        let next_line = if !snap.is_initialized {
            "* Next: press [i] to initialize .axiomledger/".to_string()
        } else if let Some(active) = &snap.active_event {
            format!("* RUNNING: {active}")
        } else {
            format!(
                "* Next: {}",
                recommended_command_for_project(snap.phase, &snap.agent_label, &snap.model_label)
            )
        };
        out.push_str(&format!(
            "{}\n",
            box_line(&truncate(&next_line, TOTAL_WIDTH - 4), TOTAL_WIDTH, &c)
        ));
    }
    let controls = if snap.is_initialized {
        if snap.daemon_running {
            "[i] Init [x] Stop [o] Web [p] Proj [h] Model [a] Next [w] Sess [1-6] [r] Ref [q] Quit"
        } else {
            "[i] Init [u] Up   [o] Web [p] Proj [h] Model [a] Next [w] Sess [1-6] [r] Ref [q] Quit"
        }
    } else {
        "[i] INIT PROJECT  [p] Proj  [h] Model  [1-6] Tabs  [?] Help  [q] Quit"
    };
    out.push_str(&format!(
        "{}\n",
        box_line(&c(ANSI_MUTED, controls), TOTAL_WIDTH, &c)
    ));
    out.push_str(&format!("{}\n", box_bottom(TOTAL_WIDTH, &c)));
    out.push_str(&c(ANSI_CYAN, &format!("axL ({}) > ", snap.project_name)));
    out
}

fn render_dashboard_panes(snap: &TuiSnapshot, c: &dyn Fn(&str, &str) -> String, out: &mut String) {
    // Row 1: Velocity graph (wide left) + Harness list (narrow right)
    let vel_series = velocity_series(&snap.blocks);
    let vel_rows = render_braille_chart(&vel_series, LEFT_WIDE - 10, 4, ANSI_CYAN, c);
    let left_top_lines = vec![
        format!("100% │{}", vel_rows[0]),
        format!("     │{}", vel_rows[1]),
        format!("  0% │{}", vel_rows[2]),
        format!("     │{}", vel_rows[3]),
        format!("      0s{}Now", " ".repeat((LEFT_WIDE - 20).max(1))),
    ];

    let mut right_top_lines = Vec::new();
    right_top_lines.push(format!("{:<13} {:<10}", "Harness", "Status"));
    for h in HARNESS_CHOICES.iter().take(4) {
        let name = h.as_str();
        let active = snap.agent_label.eq_ignore_ascii_case(name);
        let status = if snap.installed_harnesses.iter().any(|k| k == name) {
            if h.is_local_server() {
                "local"
            } else {
                "installed"
            }
        } else if h.is_local_server() {
            "server"
        } else {
            "-"
        };
        let row = format!("{:<13} {:<10}", truncate(name, 13), status);
        if active {
            right_top_lines.push(c(ANSI_SELECT, &pad_to(&row, RIGHT_NARROW - 4)));
        } else {
            right_top_lines.push(row);
        }
    }

    push_side_by_side(
        (" Velocity & Commits ", LEFT_WIDE, &left_top_lines),
        (" Harness ", RIGHT_NARROW, &right_top_lines),
        c,
        out,
    );

    // Row 2: Ledger & Verification graph (left half) + Pipeline & Gates table (right half)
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
    let done_tasks = snap
        .tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Completed)
        .count();
    let total_tasks = snap.tasks.len();
    let pct = (done_tasks * 100).checked_div(total_tasks).unwrap_or(0);

    let mem_series = verification_series(&snap.blocks);
    let mem_rows = render_braille_chart(&mem_series, LEFT_HALF - 10, 3, ANSI_PURPLE, c);
    let left_mid_lines = vec![
        format!(
            "100% │{} ",
            c(
                ANSI_PURPLE,
                &truncate(
                    &format!("Ver:{verified}  Rej:{rejected}  Blk:{}", snap.blocks.len()),
                    LEFT_HALF - 10
                )
            )
        ),
        format!("     │{}", mem_rows[0]),
        format!("  0% │{}", mem_rows[1]),
        format!(
            "  Tasks:{pct:>3}% {} {done_tasks}/{total_tasks}",
            render_progress_bar(pct, 12)
        ),
        format!("  Model: {}", truncate(&snap.model_label, LEFT_HALF - 12)),
    ];

    let stage_idx = phase_to_stage_index(snap.phase);
    let dag_hint = if total_tasks > 0 {
        format!("{done_tasks}/{total_tasks} ({pct}%)")
    } else {
        "dag/seal".to_string()
    };
    let right_mid_lines = vec![
        format!("{:<20} {:<10} {}", "Gate / Stage", "Status", "Next"),
        format_gate_row(1, "Plan", stage_idx, "intent.md", c),
        format_gate_row(2, "Review", stage_idx, "audit.md", c),
        format_gate_row(3, "Freeze", stage_idx, "specs/", c),
        format_gate_row(4, "Build / Ship", stage_idx, &dag_hint, c),
    ];

    push_side_by_side(
        (" Verification ", LEFT_HALF, &left_mid_lines),
        (" Pipeline & Gates ", RIGHT_HALF, &right_mid_lines),
        c,
        out,
    );

    // Row 3: Stream Activity (left half) + Projects & Sessions (right half)
    let stream_series = stream_activity_series(&snap.blocks, &snap.sessions);
    let st_rows = render_braille_chart(&stream_series, LEFT_HALF - 10, 3, ANSI_AMBER, c);
    let left_bot_lines = vec![
        format!("  Hi │{}", st_rows[0]),
        format!("     │{}", st_rows[1]),
        format!("   0 │{}", st_rows[2]),
        format!(
            "  Daemon: {}  Wrapped: {}",
            if snap.daemon_running { "ON " } else { "OFF" },
            count_running(&snap.sessions)
        ),
    ];

    let mut right_bot_lines = vec![format!(
        "{:<15} {:<11} {:<9} {}",
        "Name", "Stage", "Harness", "Stat"
    )];
    for p in snap.projects.iter().take(2) {
        let is_active = snap.active_project.as_deref() == Some(p.name.as_str());
        let p_stage = if is_active {
            if !snap.is_initialized {
                "Uninit"
            } else {
                recommend_next_step(snap.phase).stage_label
            }
        } else if p.config_path.is_some() {
            "Init"
        } else {
            "Uninit"
        };
        let stat = if is_active && snap.daemon_running {
            "ONLINE"
        } else if p.config_path.is_some() {
            "READY"
        } else {
            "NEW"
        };
        let row = format!(
            "{:<15} {:<11} {:<9} {}",
            truncate(&p.name, 15),
            truncate(p_stage, 11),
            truncate(p.agent_preset.as_deref().unwrap_or("-"), 9),
            stat
        );
        if is_active {
            right_bot_lines.push(c(ANSI_SELECT, &pad_to(&row, RIGHT_HALF - 4)));
        } else {
            right_bot_lines.push(row);
        }
    }
    if let Some(sess) = snap.sessions.last() {
        let row = format!(
            "{:<15} {:<11} {:<9} {}",
            truncate(&sess.id, 15),
            "wrapped",
            truncate(&sess.harness, 9),
            sess.status.to_ascii_uppercase()
        );
        right_bot_lines.push(c(ANSI_GREEN, &row));
    } else if snap.projects.is_empty() {
        right_bot_lines.push(c(ANSI_MUTED, "(no projects registered yet — press p)"));
    }

    push_side_by_side(
        (" Activity ", LEFT_HALF, &left_bot_lines),
        (" Projects & Sessions ", RIGHT_HALF, &right_bot_lines),
        c,
        out,
    );
}

fn render_projects_tab(snap: &TuiSnapshot, c: &dyn Fn(&str, &str) -> String, out: &mut String) {
    out.push_str(&format!(
        "{}\n",
        box_top(
            " Projects Registry ([p] switch/add/rm, [i] init) ",
            TOTAL_WIDTH,
            c
        )
    ));
    let header = format!(
        "{:<4} {:<18} {:<12} {:<18} {}",
        "#", "Name", "Harness", "Model", "Path"
    );
    out.push_str(&format!("{}\n", box_line(&header, TOTAL_WIDTH, c)));
    if snap.projects.is_empty() {
        out.push_str(&format!(
            "{}\n",
            box_line(&c(ANSI_MUTED, "(no projects registered)"), TOTAL_WIDTH, c)
        ));
    } else {
        for (idx, p) in snap.projects.iter().enumerate() {
            let is_active = snap.active_project.as_deref() == Some(p.name.as_str());
            let row = format!(
                "{:<4} {:<18} {:<12} {:<18} {}",
                idx + 1,
                truncate(&p.name, 18),
                truncate(p.agent_preset.as_deref().unwrap_or("unset"), 12),
                truncate(p.model.as_deref().unwrap_or("unset"), 18),
                truncate(&p.path.display().to_string(), 34),
            );
            let styled = if is_active {
                c(ANSI_SELECT, &pad_to(&row, TOTAL_WIDTH - 4))
            } else {
                row
            };
            out.push_str(&format!("{}\n", box_line(&styled, TOTAL_WIDTH, c)));
        }
    }
    out.push_str(&format!("{}\n", box_bottom(TOTAL_WIDTH, c)));
}

fn render_harnesses_tab(snap: &TuiSnapshot, c: &dyn Fn(&str, &str) -> String, out: &mut String) {
    out.push_str(&format!(
        "{}\n",
        box_top(
            " Supported Harnesses ([h] select harness & live models) ",
            TOTAL_WIDTH,
            c
        )
    ));
    let header = format!(
        "{:<14} {:<14} {:<12} {}",
        "Harness", "Type", "Detected", "Default Endpoint"
    );
    out.push_str(&format!("{}\n", box_line(&header, TOTAL_WIDTH, c)));
    for h in HARNESS_CHOICES {
        let active = snap.agent_label.eq_ignore_ascii_case(h.as_str());
        let kind = if h.is_local_server() {
            "local server"
        } else if h.is_gui() {
            "gui"
        } else {
            "cli"
        };
        let detected = if snap.installed_harnesses.iter().any(|k| k == h.as_str()) {
            "yes"
        } else {
            "no"
        };
        let ep = h.default_endpoint().unwrap_or("-");
        let row = format!("{:<14} {:<14} {:<12} {}", h.as_str(), kind, detected, ep);
        let styled = if active {
            c(ANSI_SELECT, &pad_to(&row, TOTAL_WIDTH - 4))
        } else {
            row
        };
        out.push_str(&format!("{}\n", box_line(&styled, TOTAL_WIDTH, c)));
    }
    out.push_str(&format!("{}\n", box_bottom(TOTAL_WIDTH, c)));
}

fn render_streams_tab(snap: &TuiSnapshot, c: &dyn Fn(&str, &str) -> String, out: &mut String) {
    out.push_str(&format!(
        "{}\n",
        box_top(" Live Ledger, Oracle & Agent Streams ", TOTAL_WIDTH, c)
    ));
    if snap.blocks.is_empty() && snap.sessions.is_empty() {
        out.push_str(&format!(
            "{}\n",
            box_line(
                &c(
                    ANSI_MUTED,
                    "[idle] waiting for ledger blocks or wrapped sessions..."
                ),
                TOTAL_WIDTH,
                c
            )
        ));
    } else {
        for blk in snap.blocks.iter().rev().take(12).rev() {
            let (source, badge, badge_color, desc) = classify_block(&blk.tx);
            let hash_short = ledger_proto::block_hash(blk)
                .map(|h| short_hex(&h))
                .unwrap_or_else(|_| "--------".to_string());
            let row = format!(
                "H{:<4} [{:<7}] {hash_short} {:<56} {}",
                blk.header.height,
                source,
                truncate(&desc, 56),
                c(badge_color, badge)
            );
            out.push_str(&format!("{}\n", box_line(&row, TOTAL_WIDTH, c)));
        }
        for sess in snap.sessions.iter().rev().take(4) {
            let badge_color = if sess.status == "running" {
                ANSI_GREEN
            } else {
                ANSI_MUTED
            };
            let row = format!(
                "LIVE  [{:<7}] {:<8} {:<56} {}",
                truncate(&sess.harness, 7),
                truncate(&sess.id, 8),
                truncate(&sess.worktree.display().to_string(), 56),
                c(
                    badge_color,
                    &format!("[{}]", sess.status.to_ascii_uppercase())
                )
            );
            out.push_str(&format!("{}\n", box_line(&row, TOTAL_WIDTH, c)));
        }
    }
    out.push_str(&format!("{}\n", box_bottom(TOTAL_WIDTH, c)));
}

fn render_logs_tab(snap: &TuiSnapshot, c: &dyn Fn(&str, &str) -> String, out: &mut String) {
    let src_label = snap.log_source.as_deref().unwrap_or("all");
    let title = format!(
        " Logs [level:{} src:{src_label}] (l:level s:src r:ref) ",
        snap.log_level.label()
    );
    out.push_str(&format!("{}\n", box_top(&title, TOTAL_WIDTH, c)));
    let summary = format!(
        "Proj:{} | Init:{} | Daemon:{} | Stage:{} | H:{}",
        truncate(&snap.project_name, 14),
        if snap.is_initialized { "yes" } else { "no" },
        if snap.daemon_running {
            "ONLINE"
        } else {
            "OFFLINE"
        },
        recommend_next_step(snap.phase).stage_label,
        snap.height,
    );
    out.push_str(&format!(
        "{}\n",
        box_line(
            &c(ANSI_CYAN, &truncate(&summary, TOTAL_WIDTH - 4)),
            TOTAL_WIDTH,
            c
        )
    ));
    if snap.logs.is_empty() {
        out.push_str(&format!(
            "{}\n",
            box_line(
                &c(
                    ANSI_MUTED,
                    "[no events match current filter — press l/s to adjust or run any axL command]"
                ),
                TOTAL_WIDTH,
                c
            )
        ));
    } else {
        for entry in snap.logs.iter().rev().take(16).rev() {
            let color_code = if entry.contains("[ERR]") || entry.contains("ERROR") {
                ANSI_RED
            } else if entry.contains("[WARN]") || entry.contains("WARN") {
                ANSI_AMBER
            } else if entry.contains("[OK]") || entry.contains("(ok)") {
                ANSI_GREEN
            } else {
                ANSI_MUTED
            };
            out.push_str(&format!(
                "{}\n",
                box_line(
                    &c(color_code, &truncate(entry, TOTAL_WIDTH - 4)),
                    TOTAL_WIDTH,
                    c
                )
            ));
        }
    }
    out.push_str(&format!("{}\n", box_bottom(TOTAL_WIDTH, c)));
}

fn render_gates_tab(snap: &TuiSnapshot, c: &dyn Fn(&str, &str) -> String, out: &mut String) {
    let stage_idx = phase_to_stage_index(snap.phase);
    let gate_node = |num: usize, label: &str| {
        if stage_idx > num {
            c(ANSI_GREEN, &format!("[x] {label}"))
        } else if stage_idx == num {
            c(ANSI_CYAN, &format!("[*] {label}"))
        } else {
            c(ANSI_MUTED, &format!("[ ] {label}"))
        }
    };
    let arrow = c(ANSI_MUTED, " -> ");

    // Top box: visual horizontal 5-gate pipeline + aggregate DAG counters
    out.push_str(&format!(
        "{}\n",
        box_top(" 5-Gate Pipeline Flow ", TOTAL_WIDTH, c)
    ));
    let flow = format!(
        "{}{arrow}{}{arrow}{}{arrow}{}{arrow}{}{arrow}{}",
        gate_node(1, "G1:Plan"),
        gate_node(2, "G2:Audit"),
        gate_node(3, "G3:Freeze"),
        gate_node(4, "G4:DAG"),
        gate_node(5, "G5a:Verify"),
        gate_node(6, "G5b:Seal"),
    );
    out.push_str(&format!("{}\n", box_line(&flow, TOTAL_WIDTH, c)));

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    if let Some(timing_line) = render_gate_timings_line(&snap.blocks, now_ns) {
        out.push_str(&format!(
            "{}\n",
            box_line(
                &c(ANSI_MUTED, &truncate(&timing_line, TOTAL_WIDTH - 4)),
                TOTAL_WIDTH,
                c
            )
        ));
    }

    let total = snap.tasks.len();
    let done = snap
        .tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Completed)
        .count();
    let locked = snap
        .tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Locked)
        .count();
    let verify = snap
        .tasks
        .iter()
        .filter(|t| t.status == TaskStatus::PendingVerification)
        .count();
    let ready = snap
        .tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Ready)
        .count();
    let blocked = snap
        .tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Blocked)
        .count();
    let pct = (done * 100).checked_div(total).unwrap_or(0);
    let summary = format!(
        "Stage: {}  |  DAG: {} {:>3}% ({done}/{total})  |  Done:{done} Lock:{locked} Ver:{verify} Rdy:{ready} Blk:{blocked}",
        recommend_next_step(snap.phase).stage_label,
        render_progress_bar(pct, 16),
        pct,
    );
    out.push_str(&format!(
        "{}\n",
        box_line(&truncate(&summary, TOTAL_WIDTH - 4), TOTAL_WIDTH, c)
    ));
    let gate_activity = if let Some(active) = &snap.active_event {
        c(
            ANSI_AMBER,
            &truncate(&format!("RUNNING: {active}"), TOTAL_WIDTH - 4),
        )
    } else if snap.daemon_running {
        c(
            ANSI_MUTED,
            &truncate(
                &format!(
                    "IDLE (waiting for input) — run: {}",
                    recommended_command_for_project(
                        snap.phase,
                        &snap.agent_label,
                        &snap.model_label
                    )
                ),
                TOTAL_WIDTH - 4,
            ),
        )
    } else {
        c(
            ANSI_MUTED,
            "OFFLINE — press [u] to start ledgerd + verus-oracle",
        )
    };
    out.push_str(&format!("{}\n", box_line(&gate_activity, TOTAL_WIDTH, c)));
    out.push_str(&format!("{}\n", box_bottom(TOTAL_WIDTH, c)));

    // Bottom box: DAG Task Graph & Live Progress
    out.push_str(&format!(
        "{}\n",
        box_top(
            " DAG Task Graph & Live Progress ([6:Gates]) ",
            TOTAL_WIDTH,
            c
        )
    ));
    if snap.tasks.is_empty() {
        out.push_str(&format!(
            "{}\n",
            box_line(
                &c(
                    ANSI_MUTED,
                    "(no DAG tasks yet — Gate 4 confirm-dag populates the live task graph)"
                ),
                TOTAL_WIDTH,
                c
            )
        ));
    } else {
        // 22 + 1 + 26 + 1 + 9 + 1 + 4 + 1 + 8 + 1 + 18 = 92 inner chars (exact 96-col box).
        let header = format!(
            "{:<22} {:<26} {:<9} {:<4} {:<8} {}",
            "Task ID", "Module", "Status", "Try", "Time", "Owner / Deps"
        );
        out.push_str(&format!("{}\n", box_line(&header, TOTAL_WIDTH, c)));
        for task in &snap.tasks {
            let (badge, badge_color) = match task.status {
                TaskStatus::Completed => ("[DONE]", ANSI_GREEN),
                TaskStatus::Locked => ("[LOCKED]", ANSI_AMBER),
                TaskStatus::PendingVerification => ("[VERIFY]", ANSI_CYAN),
                TaskStatus::Ready => ("[READY]", ANSI_CYAN),
                TaskStatus::Blocked => ("[BLOCK]", ANSI_MUTED),
                TaskStatus::Split => ("[SPLIT]", ANSI_PURPLE),
            };
            let elapsed = compute_task_elapsed(&snap.blocks, &task.id, task.status, now_ns);
            let owner = task
                .locked_by
                .as_ref()
                .map(|id| format!("by {:02x}{:02x}{:02x}{:02x}", id[0], id[1], id[2], id[3]));
            let owner_or_deps = match (owner, task.depends_on.is_empty()) {
                (Some(owner_id), _) => owner_id,
                (None, true) => "root".to_string(),
                (None, false) => format!("<- {}", task.depends_on.join(",")),
            };
            let row = format!(
                "{:<22} {:<26} {} {:<4} {:<8} {}",
                truncate(&task.id, 22),
                truncate_path_tail(&task.target_module, 26),
                c(badge_color, &format!("{badge:<9}")),
                task.retry_count,
                elapsed,
                truncate(&owner_or_deps, 18),
            );
            out.push_str(&format!("{}\n", box_line(&row, TOTAL_WIDTH, c)));
        }
    }
    out.push_str(&format!("{}\n", box_bottom(TOTAL_WIDTH, c)));
}

pub(crate) fn format_duration_secs(secs: i64) -> String {
    let total = secs.max(0);
    if total < 60 {
        format!("{total}s")
    } else if total < 3600 {
        format!("{}m{:02}s", total / 60, total % 60)
    } else {
        format!("{}h{:02}m", total / 3600, (total % 3600) / 60)
    }
}

pub(crate) fn truncate_path_tail(path: &str, max_chars: usize) -> String {
    let count = path.chars().count();
    if count <= max_chars {
        return path.to_string();
    }
    let normalized = path.replace('\\', "/");
    let file_name = normalized.rsplit('/').next().unwrap_or(path);
    if file_name.chars().count() + 4 <= max_chars {
        let prefix = ".../";
        let suffix_len = max_chars - prefix.len();
        let chars: Vec<char> = normalized.chars().collect();
        let tail: String = chars[chars.len().saturating_sub(suffix_len)..]
            .iter()
            .collect();
        if let Some(slash_idx) = tail.find('/') {
            let clean = &tail[slash_idx + 1..];
            let candidate = format!("{prefix}{clean}");
            if candidate.chars().count() <= max_chars {
                return candidate;
            }
        }
        return format!("{prefix}{file_name}");
    }
    let keep = max_chars.saturating_sub(3);
    let chars: Vec<char> = file_name.chars().collect();
    let tail: String = chars[chars.len().saturating_sub(keep)..].iter().collect();
    format!("...{tail}")
}

pub(crate) fn render_gate_timings_line(blocks: &[Block], now_ns: i64) -> Option<String> {
    let g1 = blocks
        .iter()
        .find(|b| matches!(b.tx, Tx::IntentSubmitted { .. }))
        .map(|b| b.header.timestamp_ns)?;
    let find_ts = |pred: fn(&Tx) -> bool| -> Option<i64> {
        blocks
            .iter()
            .rev()
            .find(|b| pred(&b.tx))
            .map(|b| b.header.timestamp_ns)
    };
    let g2 = find_ts(|tx| matches!(tx, Tx::BlueprintValidated { .. }));
    let g3 = find_ts(|tx| matches!(tx, Tx::BlueprintConfirmed { .. }));
    let g4 = find_ts(|tx| matches!(tx, Tx::DagConfirmed { .. }));
    let g5a = find_ts(|tx| matches!(tx, Tx::WorkVerified { .. }));
    let g5b = find_ts(|tx| matches!(tx, Tx::BlueprintSealed { .. }));
    let fmt_delta = |ts: Option<i64>| match ts {
        Some(t) => format_duration_secs(t.saturating_sub(g1) / 1_000_000_000),
        None => "-".to_string(),
    };
    let end_ns = g5b.unwrap_or_else(|| {
        let last_block_ns = blocks.last().map(|b| b.header.timestamp_ns).unwrap_or(g1);
        now_ns.max(last_block_ns)
    });
    let elapsed = format_duration_secs(end_ns.saturating_sub(g1) / 1_000_000_000);
    Some(format!(
        "Elapsed: {elapsed}  |  G1:0s  G2:{}  G3:{}  G4:{}  G5a:{}  G5b:{}",
        fmt_delta(g2),
        fmt_delta(g3),
        fmt_delta(g4),
        fmt_delta(g5a),
        fmt_delta(g5b),
    ))
}

pub(crate) fn compute_task_elapsed(
    blocks: &[Block],
    task_id: &str,
    status: TaskStatus,
    now_ns: i64,
) -> String {
    let start_ns = blocks
        .iter()
        .find(|b| matches!(&b.tx, Tx::LockClaim { task_id: id, .. } if id == task_id))
        .map(|b| b.header.timestamp_ns);
    let Some(start) = start_ns else {
        return "-".to_string();
    };
    let end_ns = blocks
        .iter()
        .rev()
        .find(|b| {
            matches!(
                &b.tx,
                Tx::ProofVerified { task_id: id, .. }
                    | Tx::ProofVerifiedWithMetrics { task_id: id, .. }
                    if id == task_id
            )
        })
        .map(|b| b.header.timestamp_ns);
    match (status, end_ns) {
        (TaskStatus::Completed, Some(end)) => {
            format_duration_secs(end.saturating_sub(start) / 1_000_000_000)
        }
        (TaskStatus::Locked | TaskStatus::PendingVerification, _) => {
            let secs = now_ns.saturating_sub(start) / 1_000_000_000;
            format!("{}*", format_duration_secs(secs))
        }
        (_, Some(end)) => format_duration_secs(end.saturating_sub(start) / 1_000_000_000),
        _ => "-".to_string(),
    }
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
    run_tui_with_filters(
        axl_home,
        cfg,
        once,
        plain,
        false,
        LogLevel::Info,
        None,
        reader,
        out,
    )
}

/// Runs `axL tui` with explicit plaintext-key opt-in and initial `[5:Logs]` filters.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_tui_with_filters<R: BufRead, W: Write>(
    axl_home: &Path,
    cfg: Option<&LoadedConfig>,
    once: bool,
    plain: bool,
    allow_plaintext_key: bool,
    log_level: LogLevel,
    log_source: Option<String>,
    reader: &mut R,
    out: &mut W,
) -> Result<(), CliError> {
    let mut prompt = |label: &str| prompt_new_passphrase_tty(label);
    run_tui_with_all_hooks(
        axl_home,
        cfg,
        once,
        plain,
        allow_plaintext_key,
        log_level,
        log_source,
        None,
        &mut prompt,
        reader,
        out,
    )
}

/// Runs `axL tui` with explicit plaintext-key opt-in forwarding for Gate 1 drag/paste intake.
#[cfg(test)]
pub(crate) fn run_tui_with_key_mode<R: BufRead, W: Write>(
    axl_home: &Path,
    cfg: Option<&LoadedConfig>,
    once: bool,
    plain: bool,
    allow_plaintext_key: bool,
    reader: &mut R,
    out: &mut W,
) -> Result<(), CliError> {
    run_tui_with_filters(
        axl_home,
        cfg,
        once,
        plain,
        allow_plaintext_key,
        LogLevel::Info,
        None,
        reader,
        out,
    )
}

/// Internal TUI runner with injectable keys directory and passphrase prompter for unit tests.
// Test-injection entry point keeping `run_tui` signature clean and stable.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_tui_with_hooks<R: BufRead, W: Write>(
    axl_home: &Path,
    cfg: Option<&LoadedConfig>,
    once: bool,
    plain: bool,
    allow_plaintext_key: bool,
    keys_dir_override: Option<&Path>,
    prompt_fn: &mut dyn FnMut(&str) -> Result<String, CliError>,
    reader: &mut R,
    out: &mut W,
) -> Result<(), CliError> {
    run_tui_with_all_hooks(
        axl_home,
        cfg,
        once,
        plain,
        allow_plaintext_key,
        LogLevel::Info,
        None,
        keys_dir_override,
        prompt_fn,
        reader,
        out,
    )
}

// Unified internal loop with injected filter defaults and test hooks.
#[allow(clippy::too_many_arguments)]
fn run_tui_with_all_hooks<R: BufRead, W: Write>(
    axl_home: &Path,
    cfg: Option<&LoadedConfig>,
    once: bool,
    plain: bool,
    allow_plaintext_key: bool,
    mut log_level: LogLevel,
    mut log_source: Option<String>,
    keys_dir_override: Option<&Path>,
    prompt_fn: &mut dyn FnMut(&str) -> Result<String, CliError>,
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
    let installed_harnesses: Vec<String> =
        detect_installed_harnesses(std::env::var_os("PATH").as_deref())
            .into_iter()
            .map(|h| h.kind.as_str().to_string())
            .collect();

    let mut active_tab = TuiTab::Dashboard;
    let mut status_line: Option<String> = None;
    let mut managed: Option<ManagedSupervisor> = None;
    let mut dynamic_cfg: Option<LoadedConfig> = cfg.cloned();
    let log_buf = LogBufferWriter::new();
    let mut registry_init = load_registry(axl_home).ok();
    let init_proj = registry_init
        .take()
        .and_then(|r| r.active_project().map(|p| p.name.clone()));
    record_event(
        axl_home,
        &EventRecord::now(
            LogLevel::Info,
            "tui",
            init_proj,
            "gui",
            "start",
            "axL GUI started",
        ),
    );
    log_buf.push_event("INFO", "axL GUI started (press 5 for Logs, 6 for Gates)");

    loop {
        let mut registry = load_registry(axl_home)?;
        let sessions = load_sessions(axl_home)?.sessions;
        let effective_cfg = dynamic_cfg.as_ref().or(cfg);
        let raw_events = read_events(axl_home, LogLevel::Debug, None, None, 64);
        let active_event = find_active_event(&raw_events).map(EventRecord::format_line);
        let mut combined_logs: Vec<String> =
            read_events(axl_home, log_level, log_source.as_deref(), None, 32)
                .into_iter()
                .map(|ev| ev.format_line())
                .collect();
        for line in log_buf.snapshot() {
            if log_source.is_none()
                || log_source.as_deref().is_some_and(|s| {
                    s.eq_ignore_ascii_case("daemon") || s.eq_ignore_ascii_case("tui")
                })
            {
                let passes_level = match log_level {
                    LogLevel::Debug => true,
                    LogLevel::Info => !line.contains("[DEBUG]"),
                    LogLevel::Warn => {
                        line.contains("[WARN]")
                            || line.contains("WARN")
                            || line.contains("[ERR]")
                            || line.contains("ERROR")
                    }
                    LogLevel::Error => line.contains("[ERR]") || line.contains("ERROR"),
                };
                if passes_level && !combined_logs.contains(&line) {
                    combined_logs.push(line);
                }
            }
        }
        let snap = build_snapshot(
            &registry,
            effective_cfg,
            sessions,
            install_label,
            &installed_harnesses,
            active_tab,
            status_line.clone(),
            combined_logs,
            log_level,
            log_source.clone(),
            active_event,
        );
        if color && !once {
            write!(out, "{ANSI_CLEAR}")?;
        }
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
        status_line = None;
        match cmd {
            "q" | "quit" | "exit" => break,
            "1" => active_tab = TuiTab::Dashboard,
            "2" => active_tab = TuiTab::Projects,
            "3" => active_tab = TuiTab::Harnesses,
            "4" => active_tab = TuiTab::Streams,
            "5" | "logs" => active_tab = TuiTab::Logs,
            "6" | "gates" | "dag" => active_tab = TuiTab::Gates,
            "l" => {
                log_level = log_level.next();
                status_line = Some(format!("Log level filter: {}", log_level.label()));
            }
            "s" => {
                log_source = next_source_filter(log_source.as_deref()).map(ToOwned::to_owned);
                status_line = Some(format!(
                    "Log source filter: {}",
                    log_source.as_deref().unwrap_or("all")
                ));
            }
            other if other.starts_with("level ") => {
                let raw = other.trim_start_matches("level ").trim();
                if let Some(parsed) = LogLevel::parse_label(raw) {
                    log_level = parsed;
                    status_line = Some(format!("Log level filter: {}", log_level.label()));
                } else {
                    status_line =
                        Some("Invalid level. Use: debug, info, warn, or error.".to_string());
                }
            }
            other if other.starts_with("source ") => {
                let raw = other.trim_start_matches("source ").trim();
                log_source = if raw.is_empty() || raw.eq_ignore_ascii_case("all") {
                    None
                } else {
                    Some(raw.to_ascii_lowercase())
                };
                status_line = Some(format!(
                    "Log source filter: {}",
                    log_source.as_deref().unwrap_or("all")
                ));
            }
            "p" | "projects" => {
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                let switched = prompt_for_project(&mut registry, &cwd, axl_home, reader, out)?;
                dynamic_cfg = discover_project_config(&switched)?;
                let msg = format!("Switched project to '{}'", switched.name);
                log_buf.push_event("INFO", &msg);
                status_line = Some(msg);
                writeln!(out, "{}", crate::registry::format_projects_table(&registry))?;
            }
            "h" | "harness" | "model" => {
                if let Some(active) = registry.active_project().cloned() {
                    let updated = prompt_for_harness_and_model(
                        &mut registry,
                        &active.name,
                        axl_home,
                        reader,
                        out,
                    )?;
                    let msg = format!(
                        "Harness: {} | Model: {}",
                        updated.agent_preset.as_deref().unwrap_or("unset"),
                        updated.model.as_deref().unwrap_or("unset")
                    );
                    log_buf.push_event("INFO", &msg);
                    status_line = Some(msg);
                } else {
                    status_line =
                        Some("No active project. Press [p] to add/select one.".to_string());
                }
            }
            "i" | "init" => {
                if let Some(mut active) = registry.active_project().cloned() {
                    match init_project_from_wizard(&active, keys_dir_override, prompt_fn) {
                        Ok(loaded) => {
                            active.config_path = Some(loaded.config_path.clone());
                            registry.upsert(active.clone(), true);
                            save_registry(axl_home, &registry)?;
                            let msg = format!(
                                "Initialized '{}' at {}",
                                active.name,
                                loaded.config_path.display()
                            );
                            log_buf.push_event("OK", &msg);
                            status_line = Some(msg);
                            dynamic_cfg = Some(loaded);
                        }
                        Err(err) => {
                            let msg = format!("Init failed: {err}");
                            log_buf.push_event("ERR", &msg);
                            status_line = Some(msg);
                        }
                    }
                } else {
                    status_line = Some("Select or add a project first with [p].".to_string());
                }
            }
            "u" | "up" => {
                if managed.is_some() {
                    status_line = Some("Daemons are already running inside this GUI.".to_string());
                } else if let Some(loaded) = effective_cfg.cloned() {
                    let active = registry.active_project().cloned();
                    let opts = build_tui_up_options(active.as_ref(), &loaded);
                    let worker_desc = if opts.no_swarm {
                        "ledgerd + verus-oracle".to_string()
                    } else if let Some(cmd) = &opts.worker_cmd {
                        format!(
                            "ledgerd + verus-oracle + swarm-runtime (cmd={cmd} workers={})",
                            opts.workers
                        )
                    } else {
                        format!(
                            "ledgerd + verus-oracle + swarm-runtime (preset={:?} workers={})",
                            opts.worker, opts.workers
                        )
                    };
                    let stop = Arc::new(AtomicBool::new(false));
                    let stop_clone = Arc::clone(&stop);
                    let mut thread_log = log_buf.clone();
                    thread_log.push_event("INFO", &format!("Starting {worker_desc}..."));
                    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("axL"));
                    let handle = thread::spawn(move || {
                        if let Err(err) = run_up(&exe, &loaded, &opts, &stop_clone, &mut thread_log)
                        {
                            thread_log.push_event("ERR", &format!("supervisor exited: {err}"));
                        } else {
                            thread_log.push_event("INFO", "supervisor stopped cleanly");
                        }
                    });
                    managed = Some(ManagedSupervisor { stop, handle });
                    status_line = Some(format!(
                        "Started {worker_desc} (press [5] for Logs, [x] to stop)."
                    ));
                } else {
                    status_line =
                        Some("Project not initialized yet. Press [i] to init first.".to_string());
                }
            }
            "x" | "stop" => {
                if let Some(sup) = managed.take() {
                    sup.stop_and_join();
                    log_buf.push_event("WARN", "Stopped GUI-managed daemons");
                    status_line = Some("Stopped GUI-managed daemons.".to_string());
                } else {
                    status_line = Some("No GUI-managed daemons running.".to_string());
                }
            }
            "o" | "web" | "open" => {
                let msg = open_web_dashboard(DEFAULT_DASHBOARD_URL, plain);
                log_buf.push_event("INFO", &msg);
                status_line = Some(msg);
            }
            "w" | "sessions" | "ps" => {
                let sreg = load_sessions(axl_home)?;
                writeln!(out, "{}", format_sessions_table(&sreg))?;
            }
            "a" | "next" => {
                if let Some(loaded) = effective_cfg {
                    status_line = Some(run_gate_prompt_in_tui(
                        axl_home,
                        loaded,
                        snap.phase,
                        allow_plaintext_key,
                        &log_buf,
                        reader,
                        out,
                    )?);
                } else {
                    status_line =
                        Some("Project not initialized yet. Press [i] to init first.".to_string());
                }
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
                    if let Some(loaded) = effective_cfg {
                        status_line = Some(submit_artifact_for_phase_in_tui(
                            axl_home,
                            loaded,
                            snap.phase,
                            maybe_path.to_path_buf(),
                            allow_plaintext_key,
                            &log_buf,
                            out,
                        )?);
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
                        "Unknown TUI action '{other}'. Use i, u, x, p, h, a, w, r, 1-6, ?, or q."
                    )?;
                }
            }
        }
    }

    if let Some(sup) = managed.take() {
        sup.stop_and_join();
    }
    Ok(())
}

pub(crate) fn run_gate_prompt_in_tui<R: BufRead, W: Write>(
    axl_home: &Path,
    cfg: &LoadedConfig,
    phase: Option<WorkflowPhase>,
    allow_plaintext_key: bool,
    log_buf: &LogBufferWriter,
    reader: &mut R,
    out: &mut W,
) -> Result<String, CliError> {
    let read_opt =
        |prompt: &str, default: &str, r: &mut R, w: &mut W| -> Result<String, CliError> {
            write!(w, "{prompt} [{default}]: ")?;
            w.flush()?;
            let mut buf = String::new();
            r.read_line(&mut buf)?;
            let val = normalize_dragged_path(&buf);
            Ok(if val.is_empty() {
                default.to_string()
            } else {
                val
            })
        };

    match phase {
        Some(WorkflowPhase::Uninitialized) => {
            let file = read_opt("Intent file", "intent.md", reader, out)?;
            submit_artifact_for_phase_in_tui(
                axl_home,
                cfg,
                phase,
                PathBuf::from(file),
                allow_plaintext_key,
                log_buf,
                out,
            )
        }
        Some(WorkflowPhase::AwaitingBlueprintAudit | WorkflowPhase::AwaitingBlueprintRevision) => {
            let report = read_opt("Audit report file", "audit.md", reader, out)?;
            let specs = read_opt("Specs directory", "specs", reader, out)?;
            run_tui_cmd(
                axl_home,
                cfg,
                "audit-blueprint",
                Command::AuditBlueprint {
                    report: resolve_under_root(cfg, &report),
                    specs: resolve_under_root(cfg, &specs),
                    repo_root: None,
                    key: None,
                    propose_addr: None,
                },
                allow_plaintext_key,
                log_buf,
                out,
            )
        }
        Some(WorkflowPhase::AwaitingBlueprintConfirm) => {
            let specs = read_opt("Specs directory", "specs", reader, out)?;
            run_tui_cmd(
                axl_home,
                cfg,
                "confirm-blueprint",
                Command::ConfirmBlueprint {
                    specs: resolve_under_root(cfg, &specs),
                    repo_root: None,
                    key: None,
                    propose_addr: None,
                },
                allow_plaintext_key,
                log_buf,
                out,
            )
        }
        Some(WorkflowPhase::AwaitingDagConfirm) => {
            let dag = read_opt("DAG JSON file", "dag.json", reader, out)?;
            run_tui_cmd(
                axl_home,
                cfg,
                "confirm-dag",
                Command::ConfirmDag {
                    dag: resolve_under_root(cfg, &dag),
                    key: None,
                    propose_addr: None,
                },
                allow_plaintext_key,
                log_buf,
                out,
            )
        }
        Some(WorkflowPhase::AwaitingExternalVerification) => {
            let report = read_opt("Verification report file", "test_report.md", reader, out)?;
            let commit = read_opt("Commit hash", "HEAD", reader, out)?;
            run_tui_cmd(
                axl_home,
                cfg,
                "verify-work",
                Command::VerifyWork {
                    report: resolve_under_root(cfg, &report),
                    commit,
                    key: None,
                    propose_addr: None,
                },
                allow_plaintext_key,
                log_buf,
                out,
            )
        }
        Some(WorkflowPhase::AwaitingSeal) => run_tui_cmd(
            axl_home,
            cfg,
            "seal",
            Command::Seal {
                key: None,
                propose_addr: None,
            },
            allow_plaintext_key,
            log_buf,
            out,
        ),
        Some(WorkflowPhase::AutonomousExecution) => {
            let registry = load_registry(axl_home)?;
            let active = registry.active_project();
            let harness_name = active
                .and_then(|p| p.agent_preset.as_deref())
                .unwrap_or("antigravity");
            let harness = HarnessKind::from_label(harness_name).unwrap_or(HarnessKind::Antigravity);
            let model = active
                .and_then(|p| p.model.clone())
                .filter(|m| !m.trim().is_empty() && !m.eq_ignore_ascii_case("unset"));
            let project_name = active
                .map(|p| p.name.clone())
                .or_else(|| {
                    cfg.root_dir
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| "default".to_string());
            let opts = WrapOptions {
                project_name: project_name.clone(),
                harness,
                model: model.clone(),
                worktree: cfg.root_dir.clone(),
                proxy_url: active.and_then(|p| p.proxy_url.clone()),
                user_data_dir: None,
                force_gui: harness.is_gui(),
                detach: true,
                dry_run: false,
                allow_env: Vec::new(),
                command: Vec::new(),
            };
            execute_wrap_with_events(axl_home, cfg, &opts, log_buf, out)
        }
        _ => {
            let rec = recommend_next_step(phase);
            writeln!(out, "Suggested: {}", rec.suggested_command)?;
            Ok(format!("Suggested: {}", rec.suggested_command))
        }
    }
}

pub(crate) fn execute_wrap_with_events<W: Write>(
    axl_home: &Path,
    cfg: &LoadedConfig,
    opts: &WrapOptions,
    log_buf: &LogBufferWriter,
    out: &mut W,
) -> Result<String, CliError> {
    record_event(
        axl_home,
        &EventRecord::now(
            LogLevel::Info,
            "agent",
            Some(opts.project_name.clone()),
            "wrap",
            "start",
            format!(
                "launching {} ({})",
                opts.harness.as_str(),
                opts.model.as_deref().unwrap_or("default")
            ),
        ),
    );
    let path_env = std::env::var_os("PATH");
    match build_wrap_plan(opts, axl_home, Some(cfg), path_env.as_deref())
        .and_then(|plan| execute_wrap_plan(opts, &plan, axl_home))
    {
        Ok(entry) => {
            let msg = format!(
                "Launched {} ({}) session={}",
                entry.harness,
                entry.model.as_deref().unwrap_or("default"),
                entry.id
            );
            record_event(
                axl_home,
                &EventRecord::now(
                    LogLevel::Info,
                    "agent",
                    Some(opts.project_name.clone()),
                    "wrap",
                    "ok",
                    &msg,
                ),
            );
            log_buf.push_event("OK", &msg);
            writeln!(out, "{msg}")?;
            Ok(msg)
        }
        Err(err) => {
            let msg = format!("Failed to launch {}: {err}", opts.harness.as_str());
            record_event(
                axl_home,
                &EventRecord::now(
                    LogLevel::Error,
                    "agent",
                    Some(opts.project_name.clone()),
                    "wrap",
                    "fail",
                    &msg,
                ),
            );
            log_buf.push_event("ERR", &msg);
            writeln!(out, "{msg}")?;
            Ok(msg)
        }
    }
}

pub(crate) const DEFAULT_DASHBOARD_ADDR: &str = "127.0.0.1:8080";
pub(crate) const DEFAULT_DASHBOARD_URL: &str = "http://127.0.0.1:8080";

fn open_web_dashboard(url: &str, skip_spawn: bool) -> String {
    if skip_spawn {
        return format!("Web dashboard ready at {url} (press [u] if offline)");
    }
    #[cfg(windows)]
    let res = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let res = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let res = std::process::Command::new("xdg-open").arg(url).spawn();

    match res {
        Ok(_) => format!("Opened web dashboard: {url} (press [u] if offline)"),
        Err(err) => format!("Dashboard URL {url} (could not launch browser: {err})"),
    }
}

/// Builds [`UpOptions`] for the in-GUI `[u]` supervisor from the active project's selected
/// harness and model so `swarm-runtime` claims DAG tasks automatically instead of running `no_swarm`.
pub(crate) fn build_tui_up_options(
    active: Option<&ProjectEntry>,
    loaded: &LoadedConfig,
) -> UpOptions {
    let harness = active
        .and_then(|p| p.agent_preset.as_deref())
        .and_then(HarnessKind::from_label);
    let model = active
        .and_then(|p| p.model.as_deref())
        .map(str::trim)
        .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("unset"));

    let (worker, worker_cmd, worker_args, workers, no_swarm) = match harness {
        Some(HarnessKind::Antigravity) => {
            let mut args = vec![
                "--print".to_string(),
                "{prompt}".to_string(),
                "--add-dir".to_string(),
                "{worktree_path}".to_string(),
                "--mode".to_string(),
                "auto".to_string(),
            ];
            if let Some(m) = model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            (None, Some("agy".to_string()), args, 4, false)
        }
        Some(HarnessKind::Codex) => (Some(WorkerPreset::Codex), None, Vec::new(), 4, false),
        Some(HarnessKind::Opencode) => (Some(WorkerPreset::Opencode), None, Vec::new(), 1, false),
        _ => (None, None, Vec::new(), 1, true),
    };

    let (verify_cmd, verify_args) = if loaded.repo_path().join("Cargo.toml").is_file() {
        (
            Some("cargo".to_string()),
            vec!["test".to_string(), "--locked".to_string()],
        )
    } else {
        (None, Vec::new())
    };

    UpOptions {
        worker,
        workers,
        worker_cmd,
        worker_args,
        lease_secs: 900,
        sandbox: SandboxMode::None,
        mock_verus: false,
        verus_bin: None,
        verify_cmd,
        verify_args,
        oracle_timeout_secs: None,
        oracle_rlimit: None,
        holdout_cmd: None,
        holdout_args: Vec::new(),
        vacuity_cmd: None,
        vacuity_args: Vec::new(),
        mutation_cmd: None,
        mutation_args: Vec::new(),
        bench_cmd: None,
        bench_args: Vec::new(),
        no_swarm,
        http_addr: Some(DEFAULT_DASHBOARD_ADDR.to_string()),
        api_token: None,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        assistant_cmd: None,
        assistant_args: Vec::new(),
    }
}

pub(crate) fn submit_artifact_for_phase_in_tui<W: Write>(
    axl_home: &Path,
    cfg: &LoadedConfig,
    phase: Option<WorkflowPhase>,
    file: PathBuf,
    allow_plaintext_key: bool,
    log_buf: &LogBufferWriter,
    out: &mut W,
) -> Result<String, CliError> {
    match phase {
        Some(WorkflowPhase::Uninitialized) => run_tui_cmd(
            axl_home,
            cfg,
            "submit-intent",
            Command::SubmitIntent {
                file,
                key: None,
                auditor_pubkey: None,
                oracle_pubkey: None,
                coordinator_pubkey: None,
                propose_addr: None,
            },
            allow_plaintext_key,
            log_buf,
            out,
        ),
        Some(WorkflowPhase::AwaitingBlueprintAudit | WorkflowPhase::AwaitingBlueprintRevision) => {
            let specs = cfg.root_dir.join("specs");
            run_tui_cmd(
                axl_home,
                cfg,
                "audit-blueprint",
                Command::AuditBlueprint {
                    report: file,
                    specs,
                    repo_root: None,
                    key: None,
                    propose_addr: None,
                },
                allow_plaintext_key,
                log_buf,
                out,
            )
        }
        Some(WorkflowPhase::AwaitingDagConfirm) => run_tui_cmd(
            axl_home,
            cfg,
            "confirm-dag",
            Command::ConfirmDag {
                dag: file,
                key: None,
                propose_addr: None,
            },
            allow_plaintext_key,
            log_buf,
            out,
        ),
        _ => {
            let normalized = file.display().to_string();
            let cmd_hint = command_for_artifact(phase, &normalized);
            writeln!(out, "Selected artifact: {normalized}")?;
            writeln!(out, "Run `{cmd_hint}` to apply it.")?;
            Ok(format!("Selected {normalized}"))
        }
    }
}

fn resolve_under_root(cfg: &LoadedConfig, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else {
        cfg.root_dir.join(p)
    }
}

fn run_tui_cmd<W: Write>(
    axl_home: &Path,
    cfg: &LoadedConfig,
    label: &str,
    cmd: Command,
    allow_plaintext_key: bool,
    log_buf: &LogBufferWriter,
    out: &mut W,
) -> Result<String, CliError> {
    let stop = AtomicBool::new(false);
    let result =
        execute_command_with_home(cmd, Some(cfg), allow_plaintext_key, axl_home, &stop, out);
    match result {
        Ok(()) => {
            let msg = if label == "submit-intent" {
                "Submitted Gate 1 intent".to_string()
            } else {
                format!("Completed {label}")
            };
            log_buf.push_event("OK", &msg);
            writeln!(out, "{msg}")?;
            Ok(msg)
        }
        Err(err) => {
            let msg = if label == "submit-intent" {
                format!("Failed to submit intent: {err}")
            } else {
                format!("Failed {label}: {err}")
            };
            log_buf.push_event("ERR", &msg);
            writeln!(out, "{msg}")?;
            Ok(msg)
        }
    }
}

// Snapshot assembler collects registry, live ledger, harness, tab, and log state.
#[allow(clippy::too_many_arguments)]
fn build_snapshot(
    registry: &ProjectRegistry,
    cfg: Option<&LoadedConfig>,
    sessions: Vec<SessionEntry>,
    install_label: &'static str,
    installed_harnesses: &[String],
    active_tab: TuiTab,
    status_line: Option<String>,
    logs: Vec<String>,
    log_level: LogLevel,
    log_source: Option<String>,
    active_event: Option<String>,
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
    let model_label = active
        .and_then(|p| p.model.clone())
        .unwrap_or_else(|| "unset".to_string());
    let sandbox_label = active
        .and_then(|p| p.sandbox.clone())
        .unwrap_or_else(|| "none".to_string());

    let (phase, height, tasks, blocks, daemon_running) = cfg
        .and_then(|c| LedgerClient::connect(&c.config.propose_addr).ok())
        .map(|client| {
            let state = match client.get_state().ok() {
                Some(ProposeResponse::StateSnapshot {
                    phase,
                    height,
                    tasks,
                    ..
                }) => (Some(phase), height, tasks, true),
                _ => (None, 0, Vec::new(), false),
            };
            let blocks = client.get_blocks(0).unwrap_or_default();
            (state.0, state.1, state.2, blocks, state.3)
        })
        .unwrap_or((None, 0, Vec::new(), Vec::new(), false));

    TuiSnapshot {
        project_name,
        project_index,
        project_total,
        agent_label,
        model_label,
        sandbox_label,
        install_label,
        is_initialized: cfg.is_some(),
        daemon_running,
        phase,
        height,
        tasks,
        blocks,
        sessions,
        projects: registry.projects.clone(),
        active_project: registry.active.clone(),
        installed_harnesses: installed_harnesses.to_vec(),
        active_tab,
        status_line,
        logs,
        log_level,
        log_source,
        active_event,
    }
}

fn velocity_series(blocks: &[Block]) -> Vec<u8> {
    if blocks.is_empty() {
        return vec![0; 16];
    }
    blocks
        .iter()
        .rev()
        .take(32)
        .rev()
        .map(|b| match b.tx {
            Tx::ProofVerified { .. } | Tx::ProofVerifiedWithMetrics { .. } => 100,
            Tx::BlueprintConfirmed { .. } | Tx::DagConfirmed { .. } => 85,
            Tx::ProofCandidate { .. } => 70,
            Tx::LockClaim { .. } => 55,
            Tx::ProofRejected { .. } => 30,
            _ => 45,
        })
        .collect()
}

fn verification_series(blocks: &[Block]) -> Vec<u8> {
    if blocks.is_empty() {
        return vec![0; 16];
    }
    let mut running: u32 = 0;
    let total = blocks.len().max(1) as u32;
    blocks
        .iter()
        .map(|b| {
            if matches!(
                b.tx,
                Tx::ProofVerified { .. }
                    | Tx::ProofVerifiedWithMetrics { .. }
                    | Tx::WorkVerified { .. }
                    | Tx::BlueprintSealed { .. }
            ) {
                running += 1;
            }
            ((running * 100) / total).min(100) as u8
        })
        .collect()
}

fn stream_activity_series(blocks: &[Block], sessions: &[SessionEntry]) -> Vec<u8> {
    let base = (count_running(sessions) as u8).saturating_mul(25).min(100);
    if blocks.is_empty() {
        return vec![base; 16];
    }
    blocks
        .iter()
        .rev()
        .take(24)
        .rev()
        .map(|b| match b.tx {
            Tx::LockClaim { .. } | Tx::ProofCandidate { .. } => base.max(70),
            Tx::ProofVerified { .. } | Tx::ProofVerifiedWithMetrics { .. } => base.max(90),
            _ => base.max(25),
        })
        .collect()
}

fn render_braille_chart(
    values: &[u8],
    width: usize,
    rows: usize,
    color_code: &str,
    c: &dyn Fn(&str, &str) -> String,
) -> Vec<String> {
    const DOTS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let mut lines = Vec::with_capacity(rows);
    for r in 0..rows {
        let row_from_bottom = rows - 1 - r;
        let lo = (row_from_bottom * 100) / rows;
        let hi = ((row_from_bottom + 1) * 100) / rows;
        let mut s = String::with_capacity(width);
        for x in 0..width {
            let v = if values.is_empty() {
                0usize
            } else {
                let idx = (x * values.len()) / width.max(1);
                usize::from(values[idx.min(values.len() - 1)])
            };
            let level = if v <= lo {
                if row_from_bottom == 0 {
                    1
                } else {
                    0
                }
            } else if v >= hi {
                8
            } else {
                (((v - lo) * 8) / (hi - lo).max(1)).clamp(1, 8)
            };
            s.push(DOTS[level]);
        }
        lines.push(c(color_code, &s));
    }
    lines
}

type PaneSpec<'a> = (&'a str, usize, &'a [String]);

fn push_side_by_side(
    left: PaneSpec<'_>,
    right: PaneSpec<'_>,
    c: &dyn Fn(&str, &str) -> String,
    out: &mut String,
) {
    let (left_title, left_w, left_lines) = left;
    let (right_title, right_w, right_lines) = right;
    out.push_str(&format!(
        "{} {}\n",
        box_top(left_title, left_w, c),
        box_top(right_title, right_w, c)
    ));
    let height = left_lines.len().max(right_lines.len());
    for i in 0..height {
        let l = left_lines.get(i).map(String::as_str).unwrap_or("");
        let r = right_lines.get(i).map(String::as_str).unwrap_or("");
        out.push_str(&format!(
            "{} {}\n",
            box_line(l, left_w, c),
            box_line(r, right_w, c)
        ));
    }
    out.push_str(&format!(
        "{} {}\n",
        box_bottom(left_w, c),
        box_bottom(right_w, c)
    ));
}

fn box_top(title: &str, width: usize, c: &dyn Fn(&str, &str) -> String) -> String {
    let title_len = title.chars().count();
    let dashes = width.saturating_sub(title_len + 2);
    c(ANSI_BORDER, &format!("┌{title}{}┐", "─".repeat(dashes)))
}

fn box_bottom(width: usize, c: &dyn Fn(&str, &str) -> String) -> String {
    c(
        ANSI_BORDER,
        &format!("└{}┘", "─".repeat(width.saturating_sub(2))),
    )
}

fn box_line(content: &str, width: usize, c: &dyn Fn(&str, &str) -> String) -> String {
    let inner = width.saturating_sub(4);
    let vis = visible_len(content);
    let padded = if vis >= inner {
        content.to_string()
    } else {
        format!("{content}{}", " ".repeat(inner - vis))
    };
    format!("{} {padded} {}", c(ANSI_BORDER, "│"), c(ANSI_BORDER, "│"))
}

fn visible_len(s: &str) -> usize {
    let mut len = 0usize;
    let mut in_escape = false;
    for ch in s.chars() {
        if in_escape {
            if ch == 'm' {
                in_escape = false;
            }
        } else if ch == '\x1b' {
            in_escape = true;
        } else {
            len += 1;
        }
    }
    len
}

fn pad_to(s: &str, width: usize) -> String {
    let vis = visible_len(s);
    if vis >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - vis))
    }
}

fn render_progress_bar(pct: usize, width: usize) -> String {
    let filled = (pct.min(100) * width) / 100;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "█".repeat(filled), "░".repeat(empty))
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

fn format_gate_row(
    num: usize,
    label: &str,
    active_stage: usize,
    next_hint: &str,
    c: &dyn Fn(&str, &str) -> String,
) -> String {
    if active_stage > num {
        c(
            ANSI_GREEN,
            &format!("[x] {num}. {:<13} {:<10} {}", label, "DONE", next_hint),
        )
    } else if active_stage == num {
        c(
            ANSI_CYAN,
            &format!("[*] {num}. {:<13} {:<10} {}", label, "ACTIVE", next_hint),
        )
    } else {
        c(
            ANSI_MUTED,
            &format!("[ ] {num}. {:<13} {:<10} {}", label, "PENDING", next_hint),
        )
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
