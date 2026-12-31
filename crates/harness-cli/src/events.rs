//! Unified append-only JSONL event log (`~/.axl/events.jsonl`) shared across CLI commands,
//! wrapped agents, background daemons, and the `axL tui` `[5:Logs]` viewer with level/source filtering.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::CliError;

const EVENTS_FILENAME: &str = "events.jsonl";

/// Severity level for unified `axL` event stream filtering.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// Short uppercase badge for CLI and TUI rendering.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERR",
        }
    }

    /// Lowercase name for filter status headers.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    /// Cycles to the next filter level inside `axL tui` (`info -> warn -> error -> debug -> info`).
    pub const fn next(self) -> Self {
        match self {
            Self::Info => Self::Warn,
            Self::Warn => Self::Error,
            Self::Error => Self::Debug,
            Self::Debug => Self::Info,
        }
    }

    /// Parses a level label case-insensitively (`debug`, `info`, `warn`, `error`/`err`).
    pub fn parse_label(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" | "err" => Some(Self::Error),
            _ => None,
        }
    }
}

/// One structured event emitted by a CLI command, TUI action, agent, or daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    pub ts_unix_secs: u64,
    pub level: LogLevel,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub action: String,
    pub status: String,
    pub message: String,
}

impl EventRecord {
    /// Constructs a timestamped event record using the current system clock.
    pub fn now(
        level: LogLevel,
        source: &str,
        project: Option<String>,
        action: &str,
        status: &str,
        message: impl Into<String>,
    ) -> Self {
        let ts_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            ts_unix_secs,
            level,
            source: source.to_string(),
            project,
            action: action.to_string(),
            status: status.to_string(),
            message: message.into(),
        }
    }

    /// Formats one event as a concise single-line log entry for CLI and TUI display.
    pub fn format_line(&self) -> String {
        let secs = self.ts_unix_secs % 86_400;
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        let proj = self
            .project
            .as_deref()
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        format!(
            "[{h:02}:{m:02}:{s:02}] [{}] [{}]{proj} {}: {} ({})",
            self.level.label(),
            self.source,
            self.action,
            self.message,
            self.status
        )
    }
}

/// Returns the path to `<axl_home>/events.jsonl`.
pub fn events_path(axl_home: &Path) -> PathBuf {
    axl_home.join(EVENTS_FILENAME)
}

/// Appends one JSONL event record to `<axl_home>/events.jsonl`.
pub fn append_event(axl_home: &Path, event: &EventRecord) -> Result<(), CliError> {
    fs::create_dir_all(axl_home)?;
    let path = events_path(axl_home);
    let mut line = serde_json::to_string(event)?;
    line.push('\n');
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

/// Best-effort append that logs a structured warning on failure without interrupting CLI commands.
pub fn record_event(axl_home: &Path, event: &EventRecord) {
    if let Err(err) = append_event(axl_home, event) {
        tracing::warn!(error = %err, action = %event.action, "failed to append event log");
    }
}

/// Reads and filters event records from `<axl_home>/events.jsonl`.
pub fn read_events(
    axl_home: &Path,
    min_level: LogLevel,
    source_filter: Option<&str>,
    project_filter: Option<&str>,
    limit: usize,
) -> Vec<EventRecord> {
    let path = events_path(axl_home);
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let src_lc = source_filter
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(str::to_ascii_lowercase);
    let proj_lc = project_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut matched: Vec<EventRecord> = raw
        .lines()
        .filter_map(|line| serde_json::from_str::<EventRecord>(line).ok())
        .filter(|ev| ev.level >= min_level)
        .filter(|ev| match src_lc.as_deref() {
            Some(want) => ev.source.eq_ignore_ascii_case(want),
            None => true,
        })
        .filter(|ev| match proj_lc.as_deref() {
            Some(want) => ev
                .project
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(want)),
            None => true,
        })
        .collect();

    if limit > 0 && matched.len() > limit {
        let drop_count = matched.len() - limit;
        matched.drain(0..drop_count);
    }
    matched
}

/// Formats filtered events into a multi-line text block for `axL logs`.
pub fn format_events_output(events: &[EventRecord]) -> String {
    if events.is_empty() {
        return "No matching events in event log.\n".to_string();
    }
    let mut out = String::new();
    for ev in events {
        out.push_str(&ev.format_line());
        out.push('\n');
    }
    out
}

/// Returns the most recent non-GUI action whose latest status is still `"start"` (no matching
/// `"ok"` or `"fail"` yet). Ignores `source == "tui"` `gui` lifecycle events so an open TUI
/// window never falsely reports itself as a running gate command.
pub fn find_active_event(events: &[EventRecord]) -> Option<&EventRecord> {
    let mut latest: std::collections::BTreeMap<(&str, Option<&str>, &str), &EventRecord> =
        std::collections::BTreeMap::new();
    for ev in events {
        if ev.source.eq_ignore_ascii_case("tui") && ev.action == "gui" {
            continue;
        }
        latest.insert((&ev.source, ev.project.as_deref(), &ev.action), ev);
    }
    latest
        .into_values()
        .filter(|ev| ev.status.eq_ignore_ascii_case("start"))
        .max_by_key(|ev| ev.ts_unix_secs)
}

/// Cycles the TUI source filter (`all -> cli -> tui -> agent -> daemon -> oracle -> all`).
pub fn next_source_filter(current: Option<&str>) -> Option<&'static str> {
    match current.map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("all") => Some("cli"),
        Some("cli") => Some("tui"),
        Some("tui") => Some("agent"),
        Some("agent") => Some("daemon"),
        Some("daemon") => Some("oracle"),
        _ => None,
    }
}
