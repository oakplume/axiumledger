//! Zero-flag interactive guided wizard (`axL`) and state-aware `axL next` assistant,
//! with separate harness selection and harness-scoped model selection (cloud & local servers).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use ledger_core::WorkflowPhase;
use ledgerd::LedgerClient;

use crate::config::{
    discover_config, init_workspace_with_prompt, InitOptions, LoadedConfig, DEFAULT_PROPOSE_ADDR,
    DEFAULT_TIP_ADDR,
};
use crate::crypto::prompt_new_passphrase_tty;
use crate::models::{discover_models_for_harness, ModelDiscoveryResult};
use crate::registry::{
    derive_project_name, load_registry, save_registry, ProjectEntry, ProjectRegistry,
};
use crate::wrap::{detect_installed_harnesses, format_detected_harnesses, HarnessKind};
use crate::CliError;

/// Ordered harness choices presented in Step 1 of harness/model configuration.
pub const HARNESS_CHOICES: &[HarnessKind] = &[
    HarnessKind::Antigravity,
    HarnessKind::Codex,
    HarnessKind::Claude,
    HarnessKind::Opencode,
    HarnessKind::Ollama,
    HarnessKind::Lmstudio,
    HarnessKind::Vllm,
    HarnessKind::Cursor,
    HarnessKind::Vscode,
    HarnessKind::Sidecar,
];

/// Recommended next-step guidance computed deterministically from the ledger phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextStepRecommendation {
    pub stage_label: &'static str,
    pub summary: &'static str,
    pub prompt: &'static str,
    pub suggested_command: &'static str,
}

/// Computes the exact guided next step for a given [`WorkflowPhase`].
pub fn recommend_next_step(phase: Option<WorkflowPhase>) -> NextStepRecommendation {
    match phase {
        None => NextStepRecommendation {
            stage_label: "Offline",
            summary: "No running ledgerd detected for this project.",
            prompt: "Start services with `axL up`, or open `axL tui` once online.",
            suggested_command: "axL up",
        },
        Some(WorkflowPhase::Uninitialized) => NextStepRecommendation {
            stage_label: "1. Plan",
            summary: "No intent submitted yet.",
            prompt: "Type your goal here, or drag/paste a path to intent.md:",
            suggested_command: "axL submit-intent --file intent.md",
        },
        Some(WorkflowPhase::AwaitingBlueprintAudit) => NextStepRecommendation {
            stage_label: "2. Review",
            summary: "Intent submitted; awaiting Gate 2 blueprint audit.",
            prompt: "Run pre-audit checks and submit the auditor report:",
            suggested_command: "axL audit-blueprint --report audit.md --specs specs",
        },
        Some(WorkflowPhase::AwaitingBlueprintRevision) => NextStepRecommendation {
            stage_label: "2. Revise",
            summary: "Blueprint audit requested changes; revise specs and re-submit.",
            prompt: "Update specs and re-submit Gate 2 audit report:",
            suggested_command: "axL audit-blueprint --report audit.md --specs specs",
        },
        Some(WorkflowPhase::AwaitingBlueprintConfirm) => NextStepRecommendation {
            stage_label: "3. Freeze",
            summary: "Blueprint validated; ready for Gate 3 human sign-off.",
            prompt: "Review summary & press Enter to Approve (or r to reject):",
            suggested_command: "axL confirm-blueprint --specs specs",
        },
        Some(WorkflowPhase::AwaitingDagConfirm) => NextStepRecommendation {
            stage_label: "3. Freeze (DAG)",
            summary: "Blueprint frozen; awaiting Gate 4 DAG confirmation.",
            prompt: "Paste a path to dag.json or press Enter to confirm:",
            suggested_command: "axL confirm-dag --dag dag.json",
        },
        Some(WorkflowPhase::AutonomousExecution) => NextStepRecommendation {
            stage_label: "4. Build",
            summary: "DAG active; workers or wrapped agents can execute tasks.",
            prompt: "Launch wrapped agent now? [Y/n] (or open `axL tui`):",
            suggested_command: "axL wrap --harness codex",
        },
        Some(WorkflowPhase::AwaitingExternalVerification) => NextStepRecommendation {
            stage_label: "5. Verify & Ship",
            summary: "All DAG tasks completed; awaiting Gate 5a external test sign-off.",
            prompt: "Review verification report & press Enter to Approve (or r to reject):",
            suggested_command: "axL verify-work --report test_report.md --commit HEAD",
        },
        Some(WorkflowPhase::AwaitingSeal) => NextStepRecommendation {
            stage_label: "5. Verify & Ship (Seal)",
            summary: "Work verified; ready to permanently seal the ledger (Gate 5b).",
            prompt: "Press Enter to Seal this release:",
            suggested_command: "axL seal",
        },
        Some(WorkflowPhase::Sealed) => NextStepRecommendation {
            stage_label: "Sealed",
            summary: "Ledger is permanently sealed and ready for evidence export.",
            prompt: "Export compliance evidence, extract traces, or start a new run:",
            suggested_command: "axL export-evidence --out evidence.json",
        },
    }
}

/// Computes the recommended command using the project's actual selected harness and model
/// (avoiding hardcoded defaults such as `codex` during `AutonomousExecution`).
pub(crate) fn recommended_command_for_project(
    phase: Option<WorkflowPhase>,
    harness: &str,
    model: &str,
) -> String {
    if phase == Some(WorkflowPhase::AutonomousExecution) {
        let h = if harness.trim().is_empty() || harness.eq_ignore_ascii_case("unset") {
            "antigravity"
        } else {
            harness
        };
        let model_arg = if model.trim().is_empty() || model.eq_ignore_ascii_case("unset") {
            String::new()
        } else {
            format!(" --model {model}")
        };
        return format!("axL wrap --harness {h}{model_arg}");
    }
    recommend_next_step(phase).suggested_command.to_string()
}

/// Strips surrounding quotes/whitespace left by drag-and-drop into a terminal prompt.
pub fn normalize_dragged_path(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

/// Runs the zero-flag interactive wizard (`axL`) or `axL next` over pluggable I/O streams.
pub fn run_guided_wizard<R: BufRead, W: Write>(
    axl_home: &Path,
    cwd: &Path,
    project_selector: Option<&str>,
    non_interactive: bool,
    reader: &mut R,
    out: &mut W,
) -> Result<(), CliError> {
    let mut prompt = |label: &str| prompt_new_passphrase_tty(label);
    run_guided_wizard_with_prompt(
        axl_home,
        cwd,
        project_selector,
        non_interactive,
        reader,
        out,
        None,
        &mut prompt,
    )
}

/// Runs the guided wizard with a pluggable keys directory override and passphrase prompter
/// for the `[i]` init action.
// Internal test-injection helper matching `run_guided_wizard` plus keys_dir/prompt hooks.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_guided_wizard_with_prompt<R: BufRead, W: Write>(
    axl_home: &Path,
    cwd: &Path,
    project_selector: Option<&str>,
    non_interactive: bool,
    reader: &mut R,
    out: &mut W,
    keys_dir_override: Option<&Path>,
    prompt_fn: &mut dyn FnMut(&str) -> Result<String, CliError>,
) -> Result<(), CliError> {
    let mut registry = load_registry(axl_home)?;
    writeln!(
        out,
        "axL v{} — Guided Multi-Project Workflow",
        env!("CARGO_PKG_VERSION")
    )?;
    writeln!(out, "----------------------------------------")?;

    let mut chosen = if let Some(sel) = project_selector {
        let selected = registry.set_active(sel)?.clone();
        save_registry(axl_home, &registry)?;
        selected
    } else if non_interactive {
        ensure_project_for_cwd(&mut registry, cwd, axl_home)?
    } else {
        prompt_for_project(&mut registry, cwd, axl_home, reader, out)?
    };

    if chosen.agent_preset.is_none() && !non_interactive {
        chosen = prompt_for_harness_and_model(&mut registry, &chosen.name, axl_home, reader, out)?;
    }

    let cfg = discover_project_config(&chosen)?;
    let is_initialized = cfg.is_some();
    let live_phase = query_live_phase(cfg.as_ref());

    print_project_summary(&registry, &chosen, is_initialized, live_phase, out)?;

    if !non_interactive {
        let suggested = if is_initialized {
            recommend_next_step(live_phase)
                .suggested_command
                .to_string()
        } else {
            format!("axL init --dir \"{}\"", chosen.path.display())
        };
        writeln!(out, "\nActions:")?;
        if !is_initialized {
            writeln!(
                out,
                "  [i]     Initialize project (.axiomledger/ with external role keys)"
            )?;
        }
        writeln!(out, "  [Enter] Keep plan ({suggested})")?;
        if is_initialized {
            writeln!(
                out,
                "  [i]     Re-run init (verify .axiomledger/ workspace)"
            )?;
        }
        writeln!(
            out,
            "  [h]     Change harness & model (antigravity, codex, opencode, ollama, lmstudio, vllm...)"
        )?;
        writeln!(out, "  [p]     Switch / add / remove project")?;
        writeln!(out, "  [w]     Launch wrapped harness command hint")?;
        writeln!(out, "  [t]     Open `axL tui` hint")?;
        writeln!(out, "  [q]     Quit")?;
        write!(out, "  (or paste a goal / drag-and-drop file path): ")?;
        out.flush()?;
        let response = read_line_trimmed(reader)?;
        match response.to_ascii_lowercase().as_str() {
            "" | "q" => {}
            "i" => {
                let loaded = init_project_from_wizard(&chosen, keys_dir_override, prompt_fn)?;
                chosen.config_path = Some(loaded.config_path.clone());
                registry.upsert(chosen.clone(), true);
                save_registry(axl_home, &registry)?;
                writeln!(
                    out,
                    "Initialized .axiomledger/ at {}",
                    loaded.config_path.display()
                )?;
                if let Some(keys_dir) = Path::new(&loaded.config.keys.human).parent() {
                    writeln!(out, "Keys stored at {}", keys_dir.display())?;
                }
                let refreshed_phase = query_live_phase(Some(&loaded));
                print_project_summary(&registry, &chosen, true, refreshed_phase, out)?;
            }
            "h" => {
                let updated = prompt_for_harness_and_model(
                    &mut registry,
                    &chosen.name,
                    axl_home,
                    reader,
                    out,
                )?;
                print_project_summary(&registry, &updated, is_initialized, live_phase, out)?;
            }
            "p" => {
                let switched = prompt_for_project(&mut registry, cwd, axl_home, reader, out)?;
                let switched_cfg = discover_project_config(&switched)?;
                let switched_phase = query_live_phase(switched_cfg.as_ref());
                print_project_summary(
                    &registry,
                    &switched,
                    switched_cfg.is_some(),
                    switched_phase,
                    out,
                )?;
            }
            "w" => {
                let h = chosen.agent_preset.as_deref().unwrap_or("codex");
                let model_flag = chosen
                    .model
                    .as_deref()
                    .map(|m| format!(" --model {m}"))
                    .unwrap_or_default();
                writeln!(out, "Run `axL wrap --harness {h}{model_flag}` to launch.")?;
            }
            "t" => {
                writeln!(out, "Run `axL tui` to open the live dashboard.")?;
            }
            _ => {
                let normalized = normalize_dragged_path(&response);
                if Path::new(&normalized).is_file() {
                    writeln!(out, "Selected artifact: {normalized}")?;
                    writeln!(
                        out,
                        "Run `{}` to apply it.",
                        command_for_artifact(live_phase, &normalized)
                    )?;
                } else {
                    writeln!(out, "Captured note: {normalized}")?;
                    writeln!(out, "Run `{suggested}` when ready.")?;
                }
            }
        }
    }

    Ok(())
}

pub(crate) fn discover_project_config(
    chosen: &ProjectEntry,
) -> Result<Option<LoadedConfig>, CliError> {
    match chosen.config_path.as_deref() {
        Some(path) if path.is_file() => discover_config(Some(path), &chosen.path),
        _ => discover_config(None, &chosen.path),
    }
}

fn query_live_phase(cfg: Option<&LoadedConfig>) -> Option<WorkflowPhase> {
    cfg.and_then(|c| LedgerClient::connect(&c.config.propose_addr).ok())
        .and_then(|client| client.get_state().ok())
        .and_then(|resp| match resp {
            ledgerd::ProposeResponse::StateSnapshot { phase, .. } => Some(phase),
            _ => None,
        })
}

pub(crate) fn init_project_from_wizard(
    chosen: &ProjectEntry,
    keys_dir_override: Option<&Path>,
    prompt_fn: &mut dyn FnMut(&str) -> Result<String, CliError>,
) -> Result<LoadedConfig, CliError> {
    init_workspace_with_prompt(
        &InitOptions {
            root_dir: chosen.path.clone(),
            repo: chosen.path.clone(),
            keys_dir: keys_dir_override.map(Path::to_path_buf),
            propose_addr: DEFAULT_PROPOSE_ADDR.to_string(),
            tip_addr: DEFAULT_TIP_ADDR.to_string(),
            force: false,
            human_passphrase: None,
            auditor_passphrase: None,
            unsafe_plaintext_keys: false,
        },
        prompt_fn,
    )
}

fn print_project_summary<W: Write>(
    registry: &ProjectRegistry,
    chosen: &ProjectEntry,
    is_initialized: bool,
    live_phase: Option<WorkflowPhase>,
    out: &mut W,
) -> Result<(), CliError> {
    let rec = recommend_next_step(live_phase);
    let pos_label = registry
        .active_position()
        .map(|(idx, total)| format!(" [{idx}/{total}]"))
        .unwrap_or_default();

    writeln!(
        out,
        "\nProject:  {}{pos_label} ({})",
        chosen.name,
        chosen.path.display()
    )?;
    writeln!(
        out,
        "Harness:  {}",
        chosen.agent_preset.as_deref().unwrap_or("unset")
    )?;
    writeln!(
        out,
        "Model:    {}",
        chosen.model.as_deref().unwrap_or("(unset)")
    )?;
    if let Some(ep) = &chosen.endpoint_url {
        writeln!(out, "Endpoint: {ep}")?;
    }
    if is_initialized {
        writeln!(out, "Stage:    {}", rec.stage_label)?;
        writeln!(out, "Status:   {}", rec.summary)?;
        writeln!(out, "\nNext Step: {}", rec.prompt)?;
        writeln!(out, "  Suggested: {}", rec.suggested_command)?;
    } else {
        writeln!(out, "Stage:    Not initialized")?;
        writeln!(
            out,
            "Status:   No .axiomledger/config.json found in this project."
        )?;
        writeln!(
            out,
            "\nNext Step: Initialize .axiomledger/ before starting ledgerd."
        )?;
        writeln!(
            out,
            "  Suggested: axL init --dir \"{}\"",
            chosen.path.display()
        )?;
    }

    let detected = detect_installed_harnesses(std::env::var_os("PATH").as_deref());
    if !detected.is_empty() {
        writeln!(out, "\nDetected local harnesses:")?;
        write!(out, "{}", format_detected_harnesses(&detected))?;
    }
    Ok(())
}

fn ensure_project_for_cwd(
    registry: &mut ProjectRegistry,
    cwd: &Path,
    axl_home: &Path,
) -> Result<ProjectEntry, CliError> {
    if let Some(active) = registry.active_project().cloned() {
        return Ok(active);
    }
    let discovered = discover_config(None, cwd)?;
    let root = discovered
        .as_ref()
        .map(|c| c.root_dir.clone())
        .unwrap_or_else(|| cwd.to_path_buf());
    let entry = ProjectEntry {
        name: derive_project_name(&root),
        path: root,
        config_path: discovered.map(|c| c.config_path),
        agent_preset: None,
        model: None,
        sandbox: Some("none".to_string()),
        proxy_url: None,
        endpoint_url: None,
    };
    registry.upsert(entry.clone(), true);
    save_registry(axl_home, registry)?;
    Ok(entry)
}

pub(crate) fn prompt_for_project<R: BufRead, W: Write>(
    registry: &mut ProjectRegistry,
    cwd: &Path,
    axl_home: &Path,
    reader: &mut R,
    out: &mut W,
) -> Result<ProjectEntry, CliError> {
    if registry.projects.is_empty() {
        let entry = ensure_project_for_cwd(registry, cwd, axl_home)?;
        writeln!(
            out,
            "Registered current directory as project '{}'.",
            entry.name
        )?;
        return Ok(entry);
    }

    writeln!(
        out,
        "Select a project (Enter for active, 'a' to add, 'd <num>' to remove):"
    )?;
    for (idx, p) in registry.projects.iter().enumerate() {
        let marker = if registry.active.as_deref() == Some(p.name.as_str()) {
            "*"
        } else {
            " "
        };
        writeln!(
            out,
            "  [{}] {marker} {} ({})",
            idx + 1,
            p.name,
            p.path.display()
        )?;
    }
    write!(out, "Choice: ")?;
    out.flush()?;
    let input = read_line_trimmed(reader)?;
    if input.is_empty() {
        return ensure_project_for_cwd(registry, cwd, axl_home);
    }
    if let Some(target) = input.strip_prefix("d ").map(str::trim) {
        let sel = match target.parse::<usize>() {
            Ok(n) if n >= 1 && n <= registry.projects.len() => {
                registry.projects[n - 1].name.clone()
            }
            _ => target.to_string(),
        };
        let removed = registry.remove(&sel)?;
        save_registry(axl_home, registry)?;
        writeln!(out, "Removed project '{}'.", removed.name)?;
        return ensure_project_for_cwd(registry, cwd, axl_home);
    }
    if input.eq_ignore_ascii_case("a") {
        write!(out, "Project path (Enter for {}): ", cwd.display())?;
        out.flush()?;
        let path_raw = normalize_dragged_path(&read_line_trimmed(reader)?);
        let root = if path_raw.is_empty() {
            cwd.to_path_buf()
        } else {
            PathBuf::from(path_raw)
        };
        let discovered = discover_config(None, &root)?;
        let entry = ProjectEntry {
            name: derive_project_name(&root),
            path: root,
            config_path: discovered.map(|c| c.config_path),
            agent_preset: None,
            model: None,
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        };
        registry.upsert(entry.clone(), true);
        save_registry(axl_home, registry)?;
        return Ok(entry);
    }
    if let Ok(num) = input.parse::<usize>() {
        if num >= 1 && num <= registry.projects.len() {
            let name = registry.projects[num - 1].name.clone();
            let chosen = registry.set_active(&name)?.clone();
            save_registry(axl_home, registry)?;
            return Ok(chosen);
        }
    }
    let chosen = registry.set_active(&input)?.clone();
    save_registry(axl_home, registry)?;
    Ok(chosen)
}

/// Separate two-step harness selection followed by harness-scoped model selection.
pub fn prompt_for_harness_and_model<R: BufRead, W: Write>(
    registry: &mut ProjectRegistry,
    project_name: &str,
    axl_home: &Path,
    reader: &mut R,
    out: &mut W,
) -> Result<ProjectEntry, CliError> {
    let path_env = std::env::var_os("PATH");
    let installed = detect_installed_harnesses(path_env.as_deref());

    // Step 1: Pick harness only (completely separate from model).
    writeln!(out, "\nStep 1 — Pick harness for '{project_name}':")?;
    for (idx, kind) in HARNESS_CHOICES.iter().enumerate() {
        let tag = if kind.is_local_server() {
            "local server"
        } else if kind.is_gui() {
            "gui"
        } else if *kind == HarnessKind::Sidecar {
            "no llm"
        } else {
            "cli"
        };
        let status = if installed.iter().any(|d| d.kind == *kind) {
            " [installed]"
        } else {
            ""
        };
        writeln!(
            out,
            "  [{:>2}] {:<12} ({tag}){status}",
            idx + 1,
            kind.as_str()
        )?;
    }
    write!(out, "Harness [1]: ")?;
    out.flush()?;
    let harness_pick = read_line_trimmed(reader)?;
    let harness = if let Ok(num) = harness_pick.parse::<usize>() {
        HARNESS_CHOICES
            .get(num.saturating_sub(1))
            .copied()
            .unwrap_or(HarnessKind::Antigravity)
    } else {
        HarnessKind::from_label(&harness_pick).unwrap_or(HarnessKind::Antigravity)
    };

    // Step 2: Optional local server endpoint for Ollama / LM Studio / vLLM.
    let endpoint_url = if let Some(default_ep) = harness.default_endpoint() {
        write!(out, "Server endpoint [{default_ep}]: ")?;
        out.flush()?;
        let raw_ep = read_line_trimmed(reader)?;
        if raw_ep.is_empty() {
            Some(default_ep.to_string())
        } else {
            Some(raw_ep)
        }
    } else {
        None
    };

    // Step 3: Query models available specifically in the chosen harness.
    let discovery =
        discover_models_for_harness(harness, endpoint_url.as_deref(), path_env.as_deref());
    let chosen_model = prompt_model_from_discovery(&discovery, reader, out)?;

    registry.update_harness_selection(
        project_name,
        Some(harness.as_str().to_string()),
        chosen_model,
        endpoint_url,
    )?;
    save_registry(axl_home, registry)?;
    registry
        .find(project_name)
        .cloned()
        .ok_or_else(|| CliError::InvalidArgument(format!("unknown project '{project_name}'")))
}

/// Prompts the user to pick a model strictly from `discovery.models` (or explicit custom ID).
pub(crate) fn prompt_model_from_discovery<R: BufRead, W: Write>(
    discovery: &ModelDiscoveryResult,
    reader: &mut R,
    out: &mut W,
) -> Result<Option<String>, CliError> {
    if discovery.harness == HarnessKind::Sidecar.as_str() {
        return Ok(None);
    }

    writeln!(
        out,
        "\nStep 2 — Pick a model available in '{}':",
        discovery.harness
    )?;
    if let Some(note) = &discovery.note {
        writeln!(out, "  Note: {note}")?;
    }
    if discovery.models.is_empty() {
        write!(
            out,
            "  No models auto-discovered. Enter model ID (or press Enter to leave unset): "
        )?;
        out.flush()?;
        let raw = read_line_trimmed(reader)?;
        return Ok((!raw.is_empty()).then_some(raw));
    }

    for (idx, m) in discovery.models.iter().enumerate() {
        writeln!(
            out,
            "  [{:>2}] {} — {} [{}]",
            idx + 1,
            m.id,
            m.label,
            m.source.label()
        )?;
    }
    writeln!(out, "  [ c] Custom model ID")?;
    write!(out, "Model [1]: ")?;
    out.flush()?;
    let pick = read_line_trimmed(reader)?;
    if pick.eq_ignore_ascii_case("c") {
        write!(out, "Custom model ID: ")?;
        out.flush()?;
        let custom = read_line_trimmed(reader)?;
        return Ok((!custom.is_empty()).then_some(custom));
    }
    if pick.is_empty() {
        return Ok(Some(discovery.models[0].id.clone()));
    }
    if let Ok(num) = pick.parse::<usize>() {
        if let Some(item) = discovery.models.get(num.saturating_sub(1)) {
            return Ok(Some(item.id.clone()));
        }
    }
    if let Some(found) = discovery
        .models
        .iter()
        .find(|m| m.id.eq_ignore_ascii_case(&pick) || m.label.eq_ignore_ascii_case(&pick))
    {
        return Ok(Some(found.id.clone()));
    }
    Ok(Some(pick))
}

pub(crate) fn command_for_artifact(phase: Option<WorkflowPhase>, path: &str) -> String {
    match phase {
        Some(WorkflowPhase::Uninitialized) => format!("axL submit-intent --file \"{path}\""),
        Some(WorkflowPhase::AwaitingBlueprintAudit | WorkflowPhase::AwaitingBlueprintRevision) => {
            format!("axL audit-blueprint --report \"{path}\" --specs specs")
        }
        Some(WorkflowPhase::AwaitingDagConfirm) => format!("axL confirm-dag --dag \"{path}\""),
        Some(WorkflowPhase::AwaitingExternalVerification) => {
            format!("axL verify-work --report \"{path}\" --commit HEAD")
        }
        _ => format!("axL pre-audit --blueprint \"{path}\""),
    }
}

fn read_line_trimmed<R: BufRead>(reader: &mut R) -> Result<String, CliError> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line.trim().to_string())
}
