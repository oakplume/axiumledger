//! Cross-platform `.axiomledger/config.json` workspace initialization and auto-discovery.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crypto::{encode_hex, generate_keypair_file, load_signing_key};
use crate::{CliError, KeyRole};

/// Hidden workspace directory created by `axiomledger init` in the project root.
pub const WORKSPACE_DIR_NAME: &str = ".axiomledger";

/// Configuration file stored inside `.axiomledger/`.
pub const CONFIG_FILE_NAME: &str = "config.json";

/// Default loopback `Rep0` proposal endpoint written into new workspace configs.
pub const DEFAULT_PROPOSE_ADDR: &str = "tcp://127.0.0.1:7100";

/// Default loopback `Pub0` broadcast endpoint written into new workspace configs.
pub const DEFAULT_TIP_ADDR: &str = "tcp://127.0.0.1:7101";

/// Relative or absolute paths to the four role Ed25519 seed files.
///
/// Private key material is never stored in `config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleKeyPaths {
    pub human: String,
    pub auditor: String,
    pub oracle: String,
    pub coordinator: String,
}

/// 64-character hex-encoded Ed25519 public keys for each role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolePubKeys {
    pub human: String,
    pub auditor: String,
    pub oracle: String,
    pub coordinator: String,
}

/// Persisted deployment configuration stored in `.axiomledger/config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    pub repo: String,
    pub propose_addr: String,
    pub tip_addr: String,
    pub ledger: String,
    pub meta_ledger: String,
    pub keys: RoleKeyPaths,
    pub pubkeys: RolePubKeys,
}

/// Loaded workspace configuration together with its resolved project root directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedConfig {
    pub root_dir: PathBuf,
    pub config_path: PathBuf,
    pub config: WorkspaceConfig,
}

impl LoadedConfig {
    /// Resolves a config-stored path against `root_dir` unless it is already absolute.
    pub fn resolve_path(&self, raw: &str) -> PathBuf {
        let path = PathBuf::from(raw);
        if path.is_absolute() {
            path
        } else {
            self.root_dir.join(path)
        }
    }

    /// Resolved path to the target Git repository.
    pub fn repo_path(&self) -> PathBuf {
        self.resolve_path(&self.config.repo)
    }

    /// Resolved path to the active `.ledger` file.
    pub fn ledger_path(&self) -> PathBuf {
        self.resolve_path(&self.config.ledger)
    }

    /// Resolved path to the `meta.ledger` file.
    pub fn meta_ledger_path(&self) -> PathBuf {
        self.resolve_path(&self.config.meta_ledger)
    }

    /// Resolved path to the Ed25519 seed file for `role`.
    pub fn key_path(&self, role: KeyRole) -> PathBuf {
        let raw = match role {
            KeyRole::Human => &self.config.keys.human,
            KeyRole::Auditor => &self.config.keys.auditor,
            KeyRole::Oracle => &self.config.keys.oracle,
            KeyRole::Coordinator => &self.config.keys.coordinator,
        };
        self.resolve_path(raw)
    }

    /// 64-character hex public key for `role`.
    pub fn pubkey(&self, role: KeyRole) -> &str {
        match role {
            KeyRole::Human => &self.config.pubkeys.human,
            KeyRole::Auditor => &self.config.pubkeys.auditor,
            KeyRole::Oracle => &self.config.pubkeys.oracle,
            KeyRole::Coordinator => &self.config.pubkeys.coordinator,
        }
    }
}

/// Options for `axiomledger init`.
#[derive(Debug, Clone)]
pub struct InitOptions {
    pub root_dir: PathBuf,
    pub repo: PathBuf,
    pub propose_addr: String,
    pub tip_addr: String,
    pub force: bool,
}

/// Initializes `.axiomledger/` with role keys, ledger directory, and `config.json`.
///
/// Existing key files are preserved unless `opts.force` is true.
pub fn init_workspace(opts: &InitOptions) -> Result<LoadedConfig, CliError> {
    let ws_dir = opts.root_dir.join(WORKSPACE_DIR_NAME);
    let keys_dir = ws_dir.join("keys");
    let ledgers_dir = ws_dir.join("ledgers");
    fs::create_dir_all(&keys_dir)?;
    fs::create_dir_all(&ledgers_dir)?;

    let human_pub = ensure_role_key(KeyRole::Human, &keys_dir.join("human.key"), opts.force)?;
    let auditor_pub = ensure_role_key(KeyRole::Auditor, &keys_dir.join("auditor.key"), opts.force)?;
    let oracle_pub = ensure_role_key(KeyRole::Oracle, &keys_dir.join("oracle.key"), opts.force)?;
    let coordinator_pub = ensure_role_key(
        KeyRole::Coordinator,
        &keys_dir.join("coordinator.key"),
        opts.force,
    )?;

    let repo_value = if opts.repo == opts.root_dir || opts.repo == Path::new(".") {
        ".".to_string()
    } else if let Ok(rel) = opts.repo.strip_prefix(&opts.root_dir) {
        normalize_config_path(rel)
    } else {
        normalize_config_path(&opts.repo)
    };

    let config = WorkspaceConfig {
        repo: repo_value,
        propose_addr: opts.propose_addr.clone(),
        tip_addr: opts.tip_addr.clone(),
        ledger: format!("{WORKSPACE_DIR_NAME}/ledgers/active.ledger"),
        meta_ledger: format!("{WORKSPACE_DIR_NAME}/ledgers/meta.ledger"),
        keys: RoleKeyPaths {
            human: format!("{WORKSPACE_DIR_NAME}/keys/human.key"),
            auditor: format!("{WORKSPACE_DIR_NAME}/keys/auditor.key"),
            oracle: format!("{WORKSPACE_DIR_NAME}/keys/oracle.key"),
            coordinator: format!("{WORKSPACE_DIR_NAME}/keys/coordinator.key"),
        },
        pubkeys: RolePubKeys {
            human: human_pub,
            auditor: auditor_pub,
            oracle: oracle_pub,
            coordinator: coordinator_pub,
        },
    };

    let config_path = ws_dir.join(CONFIG_FILE_NAME);
    let json = serde_json::to_string_pretty(&config)?;
    fs::write(&config_path, format!("{json}\n"))?;

    Ok(LoadedConfig {
        root_dir: opts.root_dir.clone(),
        config_path,
        config,
    })
}

/// Loads a specific `config.json` file and infers its project root directory.
pub fn load_config_file(config_path: &Path) -> Result<LoadedConfig, CliError> {
    let raw = fs::read_to_string(config_path)?;
    let config: WorkspaceConfig = serde_json::from_str(&raw)?;
    let root_dir = infer_root_dir(config_path);
    Ok(LoadedConfig {
        root_dir,
        config_path: config_path.to_path_buf(),
        config,
    })
}

/// Discovers `.axiomledger/config.json` from `explicit` or by walking upward from `start_dir`.
pub fn discover_config(
    explicit: Option<&Path>,
    start_dir: &Path,
) -> Result<Option<LoadedConfig>, CliError> {
    if let Some(path) = explicit {
        return load_config_file(path).map(Some);
    }

    let mut current = Some(start_dir);
    while let Some(dir) = current {
        let candidate = dir.join(WORKSPACE_DIR_NAME).join(CONFIG_FILE_NAME);
        if candidate.is_file() {
            return load_config_file(&candidate).map(Some);
        }
        current = dir.parent();
    }
    Ok(None)
}

fn ensure_role_key(role: KeyRole, path: &Path, force: bool) -> Result<String, CliError> {
    if path.is_file() && !force {
        let signing_key = load_signing_key(path)?;
        return Ok(encode_hex(signing_key.verifying_key().as_bytes()));
    }
    let generated = generate_keypair_file(role, path)?;
    Ok(encode_hex(&generated.pubkey))
}

fn infer_root_dir(config_path: &Path) -> PathBuf {
    if let Some(parent) = config_path.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some(WORKSPACE_DIR_NAME) {
            if let Some(root) = parent.parent() {
                if !root.as_os_str().is_empty() {
                    return root.to_path_buf();
                }
            }
        }
        if !parent.as_os_str().is_empty() {
            return parent.to_path_buf();
        }
    }
    PathBuf::from(".")
}

fn normalize_config_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if cfg!(windows) && !path.is_absolute() {
        raw.replace('\\', "/")
    } else {
        raw.into_owned()
    }
}
