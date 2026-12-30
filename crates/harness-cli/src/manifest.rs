//! Deterministic file hashing, specification directory manifests, and DAG JSON loading.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ledger_proto::{ExtendedDag, FileHash, Hash32, TaskNode};
use serde::Deserialize;

use crate::CliError;

const HARDENED_ROOT_FILES: &[&str] = &["Cargo.toml", "Cargo.lock", "build.rs", "src/lib.rs"];

#[derive(Deserialize)]
#[serde(untagged)]
enum DagFileFormat {
    Extended(ExtendedDag),
    List(Vec<TaskNode>),
    Wrapped { tasks: Vec<TaskNode> },
}

/// Computes the BLAKE3 digest of a single file.
pub fn hash_file(path: &Path) -> Result<Hash32, CliError> {
    let data = fs::read(path)?;
    Ok(*blake3::hash(&data).as_bytes())
}

/// Walks `specs_dir` recursively and builds a lexicographically sorted `FileHash` manifest.
///
/// Relative paths are normalized with `/` separators so manifests are identical across platforms.
pub fn build_spec_manifest(specs_dir: &Path) -> Result<Vec<FileHash>, CliError> {
    collect_hardened_spec_manifest(specs_dir, None)
}

/// Walks `specs_dir` recursively and builds a deterministic sorted `FileHash` manifest.
///
/// When `repo_root` is provided, automatically includes `Cargo.toml`, `Cargo.lock`, `build.rs`,
/// and `src/lib.rs` (when present as files under `repo_root`) with zero duplicate paths.
pub fn collect_hardened_spec_manifest(
    specs_dir: &Path,
    repo_root: Option<&Path>,
) -> Result<Vec<FileHash>, CliError> {
    let metadata = fs::metadata(specs_dir)?;
    if !metadata.is_dir() {
        return Err(CliError::InvalidSpecsDir {
            path: specs_dir.display().to_string(),
            reason: "path is not a directory".to_string(),
        });
    }

    if let Some(root) = repo_root {
        let root_meta = fs::metadata(root)?;
        if !root_meta.is_dir() {
            return Err(CliError::InvalidSpecsDir {
                path: root.display().to_string(),
                reason: "repo_root is not a directory".to_string(),
            });
        }
    }

    let mut files = Vec::new();
    collect_files_recursive(specs_dir, specs_dir, &mut files)?;

    if files.is_empty() {
        return Err(CliError::InvalidSpecsDir {
            path: specs_dir.display().to_string(),
            reason: "specs directory contains no files".to_string(),
        });
    }

    let canonical_root =
        repo_root.map(|root| fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()));

    let mut entries: BTreeMap<String, Hash32> = BTreeMap::new();
    for (rel_to_specs, full_path) in files {
        let rel_path = match canonical_root.as_deref() {
            Some(root) => {
                let canon_file = fs::canonicalize(&full_path).unwrap_or_else(|_| full_path.clone());
                match canon_file.strip_prefix(root) {
                    Ok(rel) => normalize_relative_path(rel),
                    Err(_) => rel_to_specs,
                }
            }
            None => rel_to_specs,
        };
        let digest = hash_file(&full_path)?;
        entries.insert(rel_path, digest);
    }

    if let Some(root) = repo_root {
        for hardened_rel in HARDENED_ROOT_FILES {
            let candidate = root.join(hardened_rel);
            if candidate.is_file() {
                let digest = hash_file(&candidate)?;
                entries.insert((*hardened_rel).to_string(), digest);
            }
        }
    }

    Ok(entries
        .into_iter()
        .map(|(path, blake3)| FileHash { path, blake3 })
        .collect())
}

fn collect_files_recursive(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), CliError> {
    for entry_res in fs::read_dir(current)? {
        let entry = entry_res?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let normalized = normalize_relative_path(rel);
            out.push((normalized, path));
        }
    }
    Ok(())
}

fn normalize_relative_path(rel: &Path) -> String {
    let parts: Vec<String> = rel
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}

/// Computes a deterministic BLAKE3 digest over a sorted specification manifest.
pub fn hash_spec_manifest(manifest: &[FileHash]) -> Hash32 {
    ledger_core::compute_blueprint_manifest_hash(manifest)
}

/// Parses a DAG definition JSON file into a list of [`TaskNode`]s.
///
/// Accepts either a top-level JSON array of task nodes or an object `{"tasks": [...]}`.
pub fn load_dag_file(path: &Path) -> Result<Vec<TaskNode>, CliError> {
    let contents = fs::read_to_string(path)?;
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(&contents);
    let parsed: DagFileFormat = serde_json::from_str(contents)?;
    let tasks = match parsed {
        DagFileFormat::Extended(ext) => ext.tasks.into_iter().map(|n| n.to_task_node()).collect(),
        DagFileFormat::List(tasks) | DagFileFormat::Wrapped { tasks } => tasks,
    };
    if tasks.is_empty() {
        return Err(CliError::InvalidDag(
            "DAG JSON must contain at least one task".to_string(),
        ));
    }
    Ok(tasks)
}
