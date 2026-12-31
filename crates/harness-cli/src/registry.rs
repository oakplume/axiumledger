//! Global multi-project registry (`~/.axl/projects.json`) and local per-repo install support.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::CliError;

/// Global registry directory name under the user's home directory.
pub const AXL_HOME_DIR_NAME: &str = ".axl";

/// Multi-project registry filename inside `~/.axl/`.
pub const PROJECTS_FILE_NAME: &str = "projects.json";

/// Environment variable overriding the `~/.axl` directory (used by tests and air-gapped bundles).
pub const AXL_HOME_ENV: &str = "AXL_HOME";

/// Local per-repo binary subdirectory (`./.axl/bin/axL`).
pub const LOCAL_BIN_REL_DIR: &str = ".axl/bin";

/// Saved metadata for a single registered `axL` project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectEntry {
    pub name: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
}

/// Multi-project registry persisted at `~/.axl/projects.json` (similar to `firebase use`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRegistry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<String>,
    #[serde(default)]
    pub projects: Vec<ProjectEntry>,
}

/// Resolves the `axL` global home directory (`$AXL_HOME`, `~/.axl`, or OS temp fallback).
pub fn resolve_axl_home() -> PathBuf {
    if let Some(override_dir) = std::env::var_os(AXL_HOME_ENV) {
        if !override_dir.is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        if !home.is_empty() {
            return PathBuf::from(home).join(AXL_HOME_DIR_NAME);
        }
    }
    std::env::temp_dir().join(AXL_HOME_DIR_NAME)
}

/// Returns the path to `projects.json` inside `axl_home`.
pub fn projects_registry_path(axl_home: &Path) -> PathBuf {
    axl_home.join(PROJECTS_FILE_NAME)
}

/// Loads `projects.json` from `axl_home`, returning an empty registry if the file does not exist.
pub fn load_registry(axl_home: &Path) -> Result<ProjectRegistry, CliError> {
    let path = projects_registry_path(axl_home);
    if !path.is_file() {
        return Ok(ProjectRegistry::default());
    }
    let raw = fs::read_to_string(&path)?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let registry: ProjectRegistry = serde_json::from_str(trimmed)?;
    Ok(registry)
}

/// Atomically persists `registry` to `projects.json` inside `axl_home`.
pub fn save_registry(axl_home: &Path, registry: &ProjectRegistry) -> Result<PathBuf, CliError> {
    fs::create_dir_all(axl_home)?;
    let path = projects_registry_path(axl_home);
    let tmp_path = axl_home.join(format!("{PROJECTS_FILE_NAME}.{}.tmp", std::process::id()));
    let json = serde_json::to_string_pretty(registry)?;
    fs::write(&tmp_path, format!("{json}\n"))?;
    fs::rename(&tmp_path, &path)?;
    Ok(path)
}

/// Derives a clean project name from a directory path when none is supplied explicitly.
pub fn derive_project_name(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "default".to_string())
}

impl ProjectRegistry {
    /// Registers or updates a project entry and optionally activates it.
    pub fn upsert(&mut self, entry: ProjectEntry, set_active: bool) -> String {
        let name = entry.name.clone();
        if let Some(existing) = self
            .projects
            .iter_mut()
            .find(|p| p.name == entry.name || p.path == entry.path)
        {
            *existing = entry;
        } else {
            self.projects.push(entry);
        }
        if set_active || self.active.is_none() {
            self.active = Some(name.clone());
        }
        name
    }

    /// Switches the active project by name or exact directory path.
    pub fn set_active(&mut self, selector: &str) -> Result<&ProjectEntry, CliError> {
        let target_path = Path::new(selector);
        let idx = self
            .projects
            .iter()
            .position(|p| p.name == selector || p.path == target_path)
            .ok_or_else(|| {
                CliError::InvalidArgument(format!(
                    "project '{selector}' is not registered (run 'axL add <path>' first)"
                ))
            })?;
        self.active = Some(self.projects[idx].name.clone());
        Ok(&self.projects[idx])
    }

    /// Returns the currently active project, if set and still present in `projects`.
    pub fn active_project(&self) -> Option<&ProjectEntry> {
        let active_name = self.active.as_deref()?;
        self.projects.iter().find(|p| p.name == active_name)
    }

    /// Looks up a project by name or exact path.
    pub fn find(&self, selector: &str) -> Option<&ProjectEntry> {
        let target_path = Path::new(selector);
        self.projects
            .iter()
            .find(|p| p.name == selector || p.path == target_path)
    }

    /// Updates saved harness, model, and optional local endpoint defaults for `name`.
    pub fn update_harness_selection(
        &mut self,
        name: &str,
        harness: Option<String>,
        model: Option<String>,
        endpoint_url: Option<String>,
    ) -> Result<(), CliError> {
        let entry = self
            .projects
            .iter_mut()
            .find(|p| p.name == name)
            .ok_or_else(|| CliError::InvalidArgument(format!("unknown project '{name}'")))?;
        if let Some(h) = harness {
            entry.agent_preset = Some(h);
        }
        entry.model = model;
        entry.endpoint_url = endpoint_url;
        Ok(())
    }

    /// Updates saved agent/model defaults for `name`.
    pub fn update_agent_defaults(
        &mut self,
        name: &str,
        agent_preset: Option<String>,
        model: Option<String>,
    ) -> Result<(), CliError> {
        let entry = self
            .projects
            .iter_mut()
            .find(|p| p.name == name)
            .ok_or_else(|| CliError::InvalidArgument(format!("unknown project '{name}'")))?;
        if let Some(agent) = agent_preset {
            entry.agent_preset = Some(agent);
        }
        if let Some(m) = model {
            entry.model = Some(m);
        }
        Ok(())
    }

    /// Removes a registered project by name or exact directory path.
    pub fn remove(&mut self, selector: &str) -> Result<ProjectEntry, CliError> {
        let target_path = Path::new(selector);
        let idx = self
            .projects
            .iter()
            .position(|p| p.name == selector || p.path == target_path)
            .ok_or_else(|| {
                CliError::InvalidArgument(format!("project '{selector}' is not registered"))
            })?;
        let removed = self.projects.remove(idx);
        if self.active.as_deref() == Some(removed.name.as_str()) {
            self.active = self.projects.first().map(|p| p.name.clone());
        }
        Ok(removed)
    }

    /// Returns the 1-based index and total count of the active project for header display.
    pub fn active_position(&self) -> Option<(usize, usize)> {
        let active_name = self.active.as_deref()?;
        let idx = self.projects.iter().position(|p| p.name == active_name)?;
        Some((idx + 1, self.projects.len()))
    }
}

/// Formats a human-readable list of registered projects with the active marker `*`.
pub fn format_projects_table(registry: &ProjectRegistry) -> String {
    if registry.projects.is_empty() {
        return "No registered projects yet. Run `axL add .` or `axL init`.\n".to_string();
    }
    let mut out = String::new();
    for entry in &registry.projects {
        let marker = if registry.active.as_deref() == Some(entry.name.as_str()) {
            "*"
        } else {
            " "
        };
        let agent = entry.agent_preset.as_deref().unwrap_or("unset");
        let model = entry.model.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "{marker} {:<20} agent={:<12} model={:<18} path={}\n",
            entry.name,
            agent,
            model,
            entry.path.display()
        ));
    }
    out
}

/// Installs a copy of `source_exe` locally inside `<target_dir>/.axl/bin/axL(.exe)`.
pub fn install_local_binary(source_exe: &Path, target_dir: &Path) -> Result<PathBuf, CliError> {
    if !source_exe.is_file() {
        return Err(CliError::InvalidArgument(format!(
            "source executable does not exist: {}",
            source_exe.display()
        )));
    }
    let bin_dir = target_dir.join(LOCAL_BIN_REL_DIR);
    fs::create_dir_all(&bin_dir)?;
    let bin_name = if cfg!(windows) { "axL.exe" } else { "axL" };
    let dest = bin_dir.join(bin_name);
    if fs::canonicalize(source_exe).ok() != fs::canonicalize(&dest).ok() {
        fs::copy(source_exe, &dest)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&dest)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&dest, perms)?;
    }
    Ok(dest)
}

/// Returns whether the currently running executable lives inside a local `.axl/bin/` directory.
pub fn is_local_install(exe_path: &Path) -> bool {
    let text = exe_path.to_string_lossy().replace('\\', "/");
    text.contains("/.axl/bin/")
}
