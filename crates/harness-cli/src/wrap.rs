//! Wrapped agent/app launcher (`axL wrap`), GUI profile isolation, tool auto-detection,
//! and active session tracking (`~/.axl/sessions.json`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use swarm_runtime::resolve_program_in_path;

use crate::config::LoadedConfig;
use crate::CliError;

/// Active wrapped session registry filename inside `~/.axl/`.
pub const SESSIONS_FILE_NAME: &str = "sessions.json";

/// Harmless editor preference files copied into isolated GUI `--user-data-dir` profiles.
const SAFE_UI_PREF_FILES: &[&str] = &["settings.json", "keybindings.json", "locale.json"];

/// Raw credential environment variables stripped by default when launching wrapped agents.
const STRIPPED_SECRET_ENV_VARS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AXIOMLEDGER_API_TOKEN",
];

/// Supported agent, CLI, GUI, and local model server harness targets for `axL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
pub enum HarnessKind {
    Antigravity,
    Codex,
    Claude,
    Cursor,
    Vscode,
    Opencode,
    Ollama,
    Lmstudio,
    Vllm,
    Sidecar,
    Custom,
}

impl HarnessKind {
    /// Canonical lowercase label for CLI output and session metadata.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Vscode => "vscode",
            Self::Opencode => "opencode",
            Self::Ollama => "ollama",
            Self::Lmstudio => "lmstudio",
            Self::Vllm => "vllm",
            Self::Sidecar => "sidecar",
            Self::Custom => "custom",
        }
    }

    /// Parses a harness label (including aliases like `agy` and `vmstudio`/`lm-studio`).
    pub fn from_label(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "antigravity" | "agy" => Some(Self::Antigravity),
            "codex" => Some(Self::Codex),
            "claude" | "claude-code" => Some(Self::Claude),
            "cursor" => Some(Self::Cursor),
            "vscode" | "code" => Some(Self::Vscode),
            "opencode" => Some(Self::Opencode),
            "ollama" => Some(Self::Ollama),
            "lmstudio" | "lm-studio" | "vmstudio" => Some(Self::Lmstudio),
            "vllm" => Some(Self::Vllm),
            "sidecar" => Some(Self::Sidecar),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    /// Returns `true` for desktop GUI apps that hold single-instance profile locks.
    pub const fn is_gui(self) -> bool {
        matches!(self, Self::Antigravity | Self::Cursor | Self::Vscode)
    }

    /// Returns `true` for local HTTP model server harnesses (`ollama`, `lmstudio`, `vllm`).
    pub const fn is_local_server(self) -> bool {
        matches!(self, Self::Ollama | Self::Lmstudio | Self::Vllm)
    }

    /// Default local HTTP endpoint URL for local model servers.
    pub const fn default_endpoint(self) -> Option<&'static str> {
        match self {
            Self::Ollama => Some("http://127.0.0.1:11434"),
            Self::Lmstudio => Some("http://127.0.0.1:1234"),
            Self::Vllm => Some("http://127.0.0.1:8000"),
            _ => None,
        }
    }

    /// Candidate executable names searched on `PATH` for this harness.
    pub fn candidate_binaries(self) -> &'static [&'static str] {
        match self {
            Self::Antigravity => &["antigravity", "agy"],
            Self::Codex => &["codex"],
            Self::Claude => &["claude"],
            Self::Cursor => &["cursor"],
            Self::Vscode => &["code"],
            Self::Opencode => &["opencode"],
            Self::Ollama => &["ollama"],
            Self::Lmstudio => &["lms"],
            Self::Vllm => &["vllm"],
            Self::Sidecar | Self::Custom => &[],
        }
    }

    /// Standard editor config folder name used when copying harmless UI preferences.
    fn user_prefs_dir_name(self) -> Option<&'static str> {
        match self {
            Self::Antigravity => Some("Antigravity"),
            Self::Cursor => Some("Cursor"),
            Self::Vscode => Some("Code"),
            _ => None,
        }
    }
}

/// Detected harness executable available on the local machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedHarness {
    pub kind: HarnessKind,
    pub path: PathBuf,
}

/// Persisted metadata for one wrapped session displayed in `axL ps` / Desktop Running Agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEntry {
    pub id: String,
    pub project: String,
    pub harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub worktree: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    pub started_unix_secs: u64,
    pub status: String,
}

/// Collection of active and recent wrapped sessions stored at `~/.axl/sessions.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRegistry {
    #[serde(default)]
    pub sessions: Vec<SessionEntry>,
}

/// Options controlling a single `axL wrap` invocation.
#[derive(Debug, Clone)]
pub struct WrapOptions {
    pub project_name: String,
    pub harness: HarnessKind,
    pub model: Option<String>,
    pub worktree: PathBuf,
    pub proxy_url: Option<String>,
    pub user_data_dir: Option<PathBuf>,
    pub force_gui: bool,
    pub detach: bool,
    pub dry_run: bool,
    pub allow_env: Vec<String>,
    pub command: Vec<String>,
}

/// Compiled subprocess launch plan produced before spawning or during `--dry-run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub user_data_dir: Option<PathBuf>,
    pub env_set: Vec<(String, String)>,
    pub env_remove: Vec<String>,
}

/// Returns the path to `sessions.json` inside `axl_home`.
pub fn sessions_registry_path(axl_home: &Path) -> PathBuf {
    axl_home.join(SESSIONS_FILE_NAME)
}

/// Loads `sessions.json`, returning an empty registry if absent.
pub fn load_sessions(axl_home: &Path) -> Result<SessionRegistry, CliError> {
    let path = sessions_registry_path(axl_home);
    if !path.is_file() {
        return Ok(SessionRegistry::default());
    }
    let raw = fs::read_to_string(&path)?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let registry: SessionRegistry = serde_json::from_str(trimmed)?;
    Ok(registry)
}

/// Atomically persists `registry` to `sessions.json` inside `axl_home`.
pub fn save_sessions(axl_home: &Path, registry: &SessionRegistry) -> Result<PathBuf, CliError> {
    fs::create_dir_all(axl_home)?;
    let path = sessions_registry_path(axl_home);
    let tmp_path = axl_home.join(format!("{SESSIONS_FILE_NAME}.{}.tmp", std::process::id()));
    let json = serde_json::to_string_pretty(registry)?;
    fs::write(&tmp_path, format!("{json}\n"))?;
    fs::rename(&tmp_path, &path)?;
    Ok(path)
}

/// Detects installed known agent harnesses on the supplied `PATH` value.
pub fn detect_installed_harnesses(path_env: Option<&std::ffi::OsStr>) -> Vec<DetectedHarness> {
    let kinds = [
        HarnessKind::Antigravity,
        HarnessKind::Codex,
        HarnessKind::Claude,
        HarnessKind::Cursor,
        HarnessKind::Vscode,
        HarnessKind::Opencode,
        HarnessKind::Ollama,
        HarnessKind::Lmstudio,
        HarnessKind::Vllm,
    ];
    let mut found = Vec::new();
    for kind in kinds {
        for candidate in kind.candidate_binaries() {
            let resolved = resolve_program_in_path(candidate, path_env);
            if resolved.is_file() {
                found.push(DetectedHarness {
                    kind,
                    path: resolved,
                });
                break;
            }
        }
    }
    found
}

/// Prepares an isolated `--user-data-dir` for a GUI harness and copies only harmless UI preferences.
pub fn prepare_isolated_gui_profile(
    axl_home: &Path,
    project_name: &str,
    harness: HarnessKind,
    explicit_dir: Option<&Path>,
    source_user_dir: Option<&Path>,
) -> Result<PathBuf, CliError> {
    let profile_dir = match explicit_dir {
        Some(dir) => dir.to_path_buf(),
        None => axl_home
            .join("profiles")
            .join(sanitize_component(project_name))
            .join(harness.as_str()),
    };
    let dest_user = profile_dir.join("User");
    fs::create_dir_all(&dest_user)?;

    let discovered_source = source_user_dir
        .map(Path::to_path_buf)
        .or_else(|| default_editor_user_dir(harness));
    if let Some(src_user) = discovered_source {
        if src_user.is_dir() {
            for file_name in SAFE_UI_PREF_FILES {
                let src_file = src_user.join(file_name);
                let dst_file = dest_user.join(file_name);
                if src_file.is_file() && !dst_file.exists() {
                    fs::copy(&src_file, &dst_file)?;
                }
            }
        }
    }

    Ok(profile_dir)
}

fn default_editor_user_dir(harness: HarnessKind) -> Option<PathBuf> {
    let folder = harness.user_prefs_dir_name()?;
    if cfg!(windows) {
        std::env::var_os("APPDATA").map(|base| PathBuf::from(base).join(folder).join("User"))
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|base| {
            PathBuf::from(base)
                .join("Library")
                .join("Application Support")
                .join(folder)
                .join("User")
        })
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|base| base.join(folder).join("User"))
    }
}

/// Builds a sanitized, worktree-scoped [`WrapPlan`] without spawning a child process.
pub fn build_wrap_plan(
    opts: &WrapOptions,
    axl_home: &Path,
    cfg: Option<&LoadedConfig>,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<WrapPlan, CliError> {
    let (raw_program, mut args) = if let Some((first, rest)) = opts.command.split_first() {
        (first.clone(), rest.to_vec())
    } else if let Some(default_bin) = opts
        .harness
        .candidate_binaries()
        .iter()
        .copied()
        .find(|bin| {
            let resolved = resolve_program_in_path(bin, path_env);
            resolved != Path::new(bin)
        })
        .or_else(|| opts.harness.candidate_binaries().first().copied())
    {
        (default_bin.to_string(), Vec::new())
    } else {
        return Err(CliError::InvalidArgument(
            "missing command to wrap (pass `-- <cmd> [args...]` or `--harness <name>`)".to_string(),
        ));
    };

    let program = resolve_program_in_path(&raw_program, path_env);
    let is_gui = opts.force_gui || opts.harness.is_gui();
    let user_data_dir = if is_gui {
        let dir = prepare_isolated_gui_profile(
            axl_home,
            &opts.project_name,
            opts.harness,
            opts.user_data_dir.as_deref(),
            None,
        )?;
        args.push("--user-data-dir".to_string());
        args.push(dir.to_string_lossy().into_owned());
        args.push(opts.worktree.to_string_lossy().into_owned());
        Some(dir)
    } else {
        None
    };

    let mut env_set = vec![
        ("AXIOMLEDGER_WRAPPED".to_string(), "1".to_string()),
        ("AXIOMLEDGER_PROJECT".to_string(), opts.project_name.clone()),
        (
            "AXIOMLEDGER_WORKTREE".to_string(),
            opts.worktree.to_string_lossy().into_owned(),
        ),
        (
            "AXIOMLEDGER_AGENT_PROFILE".to_string(),
            opts.harness.as_str().to_string(),
        ),
    ];
    if let Some(model) = &opts.model {
        env_set.push(("AXIOMLEDGER_MODEL".to_string(), model.clone()));
    }
    if let Some(loaded) = cfg {
        env_set.push((
            "AXIOMLEDGER_LEDGER_PROPOSE".to_string(),
            loaded.config.propose_addr.clone(),
        ));
        env_set.push((
            "AXIOMLEDGER_LEDGER_TIP".to_string(),
            loaded.config.tip_addr.clone(),
        ));
    }
    if let Some(proxy) = &opts.proxy_url {
        env_set.push(("HTTP_PROXY".to_string(), proxy.clone()));
        env_set.push(("HTTPS_PROXY".to_string(), proxy.clone()));
        env_set.push(("ALL_PROXY".to_string(), proxy.clone()));
    }

    let env_remove: Vec<String> = STRIPPED_SECRET_ENV_VARS
        .iter()
        .filter(|var| !opts.allow_env.iter().any(|allowed| allowed == **var))
        .map(|var| (*var).to_string())
        .collect();

    Ok(WrapPlan {
        program,
        args,
        cwd: opts.worktree.clone(),
        user_data_dir,
        env_set,
        env_remove,
    })
}

/// Executes a [`WrapPlan`], recording the session inside `sessions.json`.
pub fn execute_wrap_plan(
    opts: &WrapOptions,
    plan: &WrapPlan,
    axl_home: &Path,
) -> Result<SessionEntry, CliError> {
    let now_secs = current_unix_secs();
    let session_id = format!("sess-{now_secs}-{}", std::process::id());
    let mut entry = SessionEntry {
        id: session_id.clone(),
        project: opts.project_name.clone(),
        harness: opts.harness.as_str().to_string(),
        model: opts.model.clone(),
        command: format!("{} {}", plan.program.display(), plan.args.join(" "))
            .trim()
            .to_string(),
        pid: None,
        worktree: plan.cwd.clone(),
        user_data_dir: plan.user_data_dir.clone(),
        proxy_url: opts.proxy_url.clone(),
        started_unix_secs: now_secs,
        status: if opts.dry_run {
            "dry-run".to_string()
        } else {
            "running".to_string()
        },
    };

    if opts.dry_run {
        return Ok(entry);
    }

    let mut cmd = Command::new(&plan.program);
    cmd.args(&plan.args).current_dir(&plan.cwd);
    for var in &plan.env_remove {
        cmd.env_remove(var);
    }
    for (k, v) in &plan.env_set {
        cmd.env(k, v);
    }
    if opts.detach {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    }

    let mut child = cmd.spawn().map_err(|err| {
        CliError::InvalidArgument(format!(
            "failed to launch wrapped command '{}': {err}",
            plan.program.display()
        ))
    })?;
    entry.pid = Some(child.id());

    let mut reg = load_sessions(axl_home)?;
    reg.sessions.push(entry.clone());
    save_sessions(axl_home, &reg)?;

    if !opts.detach {
        let status = child.wait()?;
        let final_status = if status.success() {
            "exited".to_string()
        } else {
            format!("failed({})", status.code().unwrap_or(-1))
        };
        entry.status = final_status.clone();
        let mut updated = load_sessions(axl_home)?;
        if let Some(item) = updated.sessions.iter_mut().find(|s| s.id == session_id) {
            item.status = final_status;
        }
        save_sessions(axl_home, &updated)?;
    }

    Ok(entry)
}

/// Stops a running wrapped session by ID and updates its status in `sessions.json`.
pub fn stop_session(axl_home: &Path, session_id: &str) -> Result<SessionEntry, CliError> {
    let mut reg = load_sessions(axl_home)?;
    let entry = reg
        .sessions
        .iter_mut()
        .find(|s| s.id == session_id)
        .ok_or_else(|| CliError::InvalidArgument(format!("unknown session '{session_id}'")))?;
    if let Some(pid) = entry.pid {
        terminate_pid(pid)?;
    }
    entry.status = "stopped".to_string();
    let cloned = entry.clone();
    save_sessions(axl_home, &reg)?;
    Ok(cloned)
}

/// Formats active/recent sessions as a readable table for `axL ps`.
pub fn format_sessions_table(registry: &SessionRegistry) -> String {
    if registry.sessions.is_empty() {
        return "No wrapped sessions recorded.\n".to_string();
    }
    let mut out = String::new();
    for s in &registry.sessions {
        let pid_str = s
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "{:<20} {:<12} {:<12} pid={:<7} status={:<10} wt={}\n",
            s.id,
            s.project,
            s.harness,
            pid_str,
            s.status,
            s.worktree.display()
        ));
    }
    out
}

/// Formats installed harnesses discovered on `PATH`.
pub fn format_detected_harnesses(detected: &[DetectedHarness]) -> String {
    if detected.is_empty() {
        return "No known agent harnesses detected on PATH.\n".to_string();
    }
    let mut out = String::new();
    for item in detected {
        let mode = if item.kind.is_local_server() {
            "local"
        } else if item.kind.is_gui() {
            "gui"
        } else {
            "cli"
        };
        out.push_str(&format!(
            "  {:<12} ({mode:<5}) {}\n",
            item.kind.as_str(),
            item.path.display()
        ));
    }
    out
}

fn terminate_pid(pid: u32) -> Result<(), CliError> {
    let status = if cfg!(windows) {
        Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
    } else {
        Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
    };
    if !status.success() {
        return Err(CliError::InvalidArgument(format!(
            "could not terminate process {pid} (already exited or permission denied)"
        )));
    }
    Ok(())
}

fn sanitize_component(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
