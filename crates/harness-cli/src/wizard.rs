//! Zero-flag interactive guided wizard (`axL`) and state-aware `axL next` assistant,
//! modeled after `firebase` and `create-next-app`.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use ledger_core::WorkflowPhase;
use ledgerd::LedgerClient;

use crate::config::discover_config;
use crate::registry::{
    derive_project_name, load_registry, save_registry, ProjectEntry, ProjectRegistry,
};
use crate::wrap::{detect_installed_harnesses, format_detected_harnesses};
use crate::CliError;

/// Agent/model choices presented in the guided first-run wizard.
pub const AGENT_CHOICES: &[(&str, &str, &str)] = &[
    ("1", "antigravity", "gemini-4-neon"),
    ("2", "codex", "codex-default"),
    ("3", "claude", "claude-default"),
    ("4", "opencode", "local-default"),
    ("5", "sidecar", "none"),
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
    let mut registry = load_registry(axl_home)?;
    writeln!(
        out,
        "axL v{} — Guided Multi-Project Workflow",
        env!("CARGO_PKG_VERSION")
    )?;
    writeln!(out, "----------------------------------------")?;

    let active_entry = if let Some(sel) = project_selector {
        let selected = registry.set_active(sel)?.clone();
        save_registry(axl_home, &registry)?;
        selected
    } else if non_interactive {
        ensure_project_for_cwd(&mut registry, cwd, axl_home)?
    } else {
        prompt_for_project(&mut registry, cwd, axl_home, reader, out)?
    };

    let mut chosen = active_entry;
    if chosen.agent_preset.is_none() && !non_interactive {
        chosen = prompt_for_agent(&mut registry, &chosen.name, axl_home, reader, out)?;
    }

    let cfg = match chosen.config_path.as_deref() {
        Some(path) if path.is_file() => discover_config(Some(path), &chosen.path)?,
        _ => discover_config(None, &chosen.path)?,
    };
    let live_phase = cfg
        .as_ref()
        .and_then(|c| LedgerClient::connect(&c.config.propose_addr).ok())
        .and_then(|client| client.get_state().ok())
        .and_then(|resp| match resp {
            ledgerd::ProposeResponse::StateSnapshot { phase, .. } => Some(phase),
            _ => None,
        });

    let rec = recommend_next_step(live_phase);
    let pos_label = registry
        .active_position()
        .map(|(idx, total)| format!(" [{idx}/{total}]"))
        .unwrap_or_default();

    writeln!(
        out,
        "\nProject: {}{pos_label} ({})",
        chosen.name,
        chosen.path.display()
    )?;
    writeln!(
        out,
        "Agent:   {} (model: {})",
        chosen.agent_preset.as_deref().unwrap_or("unset"),
        chosen.model.as_deref().unwrap_or("-")
    )?;
    writeln!(out, "Stage:   {}", rec.stage_label)?;
    writeln!(out, "Status:  {}", rec.summary)?;
    writeln!(out, "\nNext Step: {}", rec.prompt)?;
    writeln!(out, "  Suggested: {}", rec.suggested_command)?;

    let detected = detect_installed_harnesses(std::env::var_os("PATH").as_deref());
    if !detected.is_empty() {
        writeln!(out, "\nDetected local harnesses:")?;
        write!(out, "{}", format_detected_harnesses(&detected))?;
    }

    if !non_interactive {
        write!(
            out,
            "\nPress Enter to keep this plan, or paste a goal/file path (q to exit): "
        )?;
        out.flush()?;
        let response = read_line_trimmed(reader)?;
        if !response.is_empty() && !response.eq_ignore_ascii_case("q") {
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
                writeln!(out, "Run `{}` when ready.", rec.suggested_command)?;
            }
        }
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
    };
    registry.upsert(entry.clone(), true);
    save_registry(axl_home, registry)?;
    Ok(entry)
}

fn prompt_for_project<R: BufRead, W: Write>(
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

    writeln!(out, "Select a project (Enter for active, or 'a' to add):")?;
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

fn prompt_for_agent<R: BufRead, W: Write>(
    registry: &mut ProjectRegistry,
    project_name: &str,
    axl_home: &Path,
    reader: &mut R,
    out: &mut W,
) -> Result<ProjectEntry, CliError> {
    writeln!(
        out,
        "\nPick your default agent & model for '{project_name}':"
    )?;
    for (num, agent, model) in AGENT_CHOICES {
        writeln!(out, "  [{num}] {agent:<12} ({model})")?;
    }
    write!(out, "Choice [1]: ")?;
    out.flush()?;
    let pick = read_line_trimmed(reader)?;
    let (_, agent, model) = AGENT_CHOICES
        .iter()
        .find(|(num, name, _)| *num == pick || name.eq_ignore_ascii_case(&pick))
        .copied()
        .unwrap_or(AGENT_CHOICES[0]);
    registry.update_agent_defaults(
        project_name,
        Some(agent.to_string()),
        Some(model.to_string()),
    )?;
    save_registry(axl_home, registry)?;
    registry
        .find(project_name)
        .cloned()
        .ok_or_else(|| CliError::InvalidArgument(format!("unknown project '{project_name}'")))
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
