//! Harness-scoped model discovery for cloud CLIs (`agy`, `codex`, `claude`, `opencode`)
//! and local inference servers (`ollama`, `lmstudio`, `vllm`).

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use swarm_runtime::resolve_program_in_path;

use crate::wrap::HarnessKind;

const CLI_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);
const HTTP_IO_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;

/// Origin of a discovered model entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModelSource {
    /// Retrieved live from the harness CLI (e.g. `agy models`, `ollama list`, `opencode models`).
    LiveCli,
    /// Retrieved live from a local HTTP API (`/api/tags` or `/v1/models`).
    LiveHttp,
    /// Curated fallback list shown when a harness CLI/server is offline or has no list command.
    Catalog,
}

impl ModelSource {
    /// Short display tag for CLI/wizard output.
    pub const fn label(self) -> &'static str {
        match self {
            Self::LiveCli => "live",
            Self::LiveHttp => "server",
            Self::Catalog => "catalog",
        }
    }
}

/// One model available inside a specific harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelOption {
    pub id: String,
    pub label: String,
    pub source: ModelSource,
}

/// Result of querying models supported by a single [`HarnessKind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelDiscoveryResult {
    pub harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub models: Vec<ModelOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Queries the models actually available in `harness`, returning harness-scoped options.
pub fn discover_models_for_harness(
    harness: HarnessKind,
    endpoint_override: Option<&str>,
    path_env: Option<&OsStr>,
) -> ModelDiscoveryResult {
    let endpoint = endpoint_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| harness.default_endpoint().map(ToOwned::to_owned));

    match harness {
        HarnessKind::Antigravity => {
            if let Some(output) = run_cli_with_timeout("agy", &["models"], path_env) {
                let parsed = parse_agy_models(&output);
                if !parsed.is_empty() {
                    return ModelDiscoveryResult {
                        harness: harness.as_str().to_string(),
                        endpoint,
                        models: parsed,
                        note: None,
                    };
                }
            }
            ModelDiscoveryResult {
                harness: harness.as_str().to_string(),
                endpoint,
                models: fallback_catalog(harness),
                note: Some("agy models unavailable; showing Antigravity catalog".to_string()),
            }
        }
        HarnessKind::Ollama => {
            if let Some(ep) = endpoint.as_deref() {
                let url = format!("{}/api/tags", ep.trim_end_matches('/'));
                if let Ok(body) = http_get_body(&url) {
                    let parsed = parse_ollama_tags_json(&body);
                    if !parsed.is_empty() {
                        return ModelDiscoveryResult {
                            harness: harness.as_str().to_string(),
                            endpoint,
                            models: parsed,
                            note: None,
                        };
                    }
                }
            }
            if let Some(output) = run_cli_with_timeout("ollama", &["list"], path_env) {
                let parsed = parse_ollama_list(&output);
                if !parsed.is_empty() {
                    return ModelDiscoveryResult {
                        harness: harness.as_str().to_string(),
                        endpoint,
                        models: parsed,
                        note: None,
                    };
                }
            }
            ModelDiscoveryResult {
                harness: harness.as_str().to_string(),
                endpoint,
                models: Vec::new(),
                note: Some(
                    "No Ollama models found (start `ollama serve` or run `ollama pull <model>`)"
                        .to_string(),
                ),
            }
        }
        HarnessKind::Lmstudio | HarnessKind::Vllm => {
            if let Some(ep) = endpoint.as_deref() {
                let url = format!("{}/v1/models", ep.trim_end_matches('/'));
                if let Ok(body) = http_get_body(&url) {
                    let parsed = parse_openai_models_json(&body);
                    if !parsed.is_empty() {
                        return ModelDiscoveryResult {
                            harness: harness.as_str().to_string(),
                            endpoint,
                            models: parsed,
                            note: None,
                        };
                    }
                }
            }
            let server_name = if harness == HarnessKind::Lmstudio {
                "LM Studio"
            } else {
                "vLLM"
            };
            ModelDiscoveryResult {
                harness: harness.as_str().to_string(),
                endpoint: endpoint.clone(),
                models: Vec::new(),
                note: Some(format!(
                    "{server_name} endpoint {} is unreachable or returned no models",
                    endpoint.as_deref().unwrap_or("(unset)")
                )),
            }
        }
        HarnessKind::Opencode => {
            if let Some(output) = run_cli_with_timeout("opencode", &["models"], path_env) {
                let parsed = parse_opencode_models(&output);
                if !parsed.is_empty() {
                    return ModelDiscoveryResult {
                        harness: harness.as_str().to_string(),
                        endpoint,
                        models: parsed,
                        note: None,
                    };
                }
            }
            // OpenCode also supports local Ollama models directly (`ollama/<model>`).
            let mut models = Vec::new();
            if let Some(ep) = HarnessKind::Ollama.default_endpoint() {
                let url = format!("{ep}/api/tags");
                if let Ok(body) = http_get_body(&url) {
                    for m in parse_ollama_tags_json(&body) {
                        models.push(ModelOption {
                            id: format!("ollama/{}", m.id),
                            label: format!("{} (via local Ollama)", m.id),
                            source: ModelSource::LiveHttp,
                        });
                    }
                }
            }
            let note = if models.is_empty() {
                Some(
                    "opencode models CLI returned no models; enter a provider/model ID manually"
                        .to_string(),
                )
            } else {
                Some(
                    "opencode models CLI unavailable; showing discovered local Ollama models"
                        .to_string(),
                )
            };
            ModelDiscoveryResult {
                harness: harness.as_str().to_string(),
                endpoint,
                models,
                note,
            }
        }
        HarnessKind::Sidecar => ModelDiscoveryResult {
            harness: harness.as_str().to_string(),
            endpoint: None,
            models: Vec::new(),
            note: Some("Sidecar mode does not run an LLM harness.".to_string()),
        },
        _ => ModelDiscoveryResult {
            harness: harness.as_str().to_string(),
            endpoint,
            models: fallback_catalog(harness),
            note: None,
        },
    }
}

/// Parses `agy models` output (`<id>\t<display name>` lines, skipping status headers).
pub fn parse_agy_models(stdout: &str) -> Vec<ModelOption> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Fetching") || trimmed.starts_with("Error") {
            continue;
        }
        if let Some((id, label)) = trimmed.split_once('\t') {
            let id = id.trim();
            let label = label.trim();
            if !id.is_empty() {
                out.push(ModelOption {
                    id: id.to_string(),
                    label: if label.is_empty() {
                        id.to_string()
                    } else {
                        label.to_string()
                    },
                    source: ModelSource::LiveCli,
                });
            }
        }
    }
    out
}

/// Parses Ollama `GET /api/tags` JSON response.
pub fn parse_ollama_tags_json(body: &str) -> Vec<ModelOption> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(arr) = val.get("models").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| item.get("name").and_then(|n| n.as_str()))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| ModelOption {
            id: name.to_string(),
            label: name.to_string(),
            source: ModelSource::LiveHttp,
        })
        .collect()
}

/// Parses `ollama list` CLI table output (skipping the header line).
pub fn parse_ollama_list(stdout: &str) -> Vec<ModelOption> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("NAME") {
            continue;
        }
        if let Some(first) = trimmed.split_whitespace().next() {
            out.push(ModelOption {
                id: first.to_string(),
                label: first.to_string(),
                source: ModelSource::LiveCli,
            });
        }
    }
    out
}

/// Parses OpenAI-compatible `GET /v1/models` JSON response (LM Studio and vLLM).
pub fn parse_openai_models_json(body: &str) -> Vec<ModelOption> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(arr) = val.get("data").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| item.get("id").and_then(|n| n.as_str()))
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(|id| ModelOption {
            id: id.to_string(),
            label: id.to_string(),
            source: ModelSource::LiveHttp,
        })
        .collect()
}

/// Parses `opencode models` CLI output, ignoring error/banner lines.
pub fn parse_opencode_models(stdout: &str) -> Vec<ModelOption> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Error:")
            || trimmed.starts_with("Database ")
            || trimmed.contains(' ')
        {
            continue;
        }
        out.push(ModelOption {
            id: trimmed.to_string(),
            label: trimmed.to_string(),
            source: ModelSource::LiveCli,
        });
    }
    out
}

/// Curated per-harness fallback catalog used when live discovery is unavailable.
pub fn fallback_catalog(harness: HarnessKind) -> Vec<ModelOption> {
    let items: &[(&str, &str)] = match harness {
        HarnessKind::Antigravity => &[
            ("gemini-helium-high", "Gemini Helium (High)"),
            ("gemini-helium-medium", "Gemini Helium (Medium)"),
            ("gemini-4-hydrogen-high", "Gemini Hydrogen (High)"),
            ("gemini-4-hydrogen-medium", "Gemini Hydrogen (Medium)"),
        ],
        HarnessKind::Codex => &[
            ("o3", "o3"),
            ("o4-mini", "o4-mini"),
            ("codex-mini-latest", "codex-mini-latest"),
        ],
        HarnessKind::Claude => &[
            ("claude-sonnet-4", "Claude Sonnet 4"),
            ("claude-opus-4", "Claude Opus 4"),
            ("claude-haiku-3.5", "Claude Haiku 3.5"),
        ],
        HarnessKind::Cursor | HarnessKind::Vscode => &[("auto", "Use IDE default model")],
        _ => &[],
    };
    items
        .iter()
        .map(|(id, label)| ModelOption {
            id: (*id).to_string(),
            label: (*label).to_string(),
            source: ModelSource::Catalog,
        })
        .collect()
}

/// Formats a [`ModelDiscoveryResult`] for terminal display.
pub fn format_models_list(result: &ModelDiscoveryResult) -> String {
    let mut out = String::new();
    out.push_str(&format!("Models for harness '{}'", result.harness));
    if let Some(ep) = &result.endpoint {
        out.push_str(&format!(" ({ep})"));
    }
    out.push_str(":\n");
    if result.models.is_empty() {
        out.push_str("  (none discovered)\n");
    } else {
        for (idx, m) in result.models.iter().enumerate() {
            out.push_str(&format!(
                "  [{}] {} — {} [{}]\n",
                idx + 1,
                m.id,
                m.label,
                m.source.label()
            ));
        }
    }
    if let Some(note) = &result.note {
        out.push_str(&format!("Note: {note}\n"));
    }
    out
}

fn run_cli_with_timeout(program: &str, args: &[&str], path_env: Option<&OsStr>) -> Option<String> {
    run_cli_with_limit(program, args, path_env, CLI_DISCOVERY_TIMEOUT)
}

pub(crate) fn run_cli_with_limit(
    program: &str,
    args: &[&str],
    path_env: Option<&OsStr>,
    timeout: Duration,
) -> Option<String> {
    let resolved = resolve_program_in_path(program, path_env);
    if !resolved.is_file() {
        return None;
    }
    let mut child = Command::new(resolved)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout_pipe = child.stdout.take();
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout_pipe {
            if let Err(err) = out.read_to_end(&mut buf) {
                tracing::debug!(error = %err, "model discovery stdout read failed");
            }
        }
        buf
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    if let Err(err) = child.kill() {
                        tracing::debug!(error = %err, "failed to kill timed-out model query");
                    }
                    if let Err(err) = child.wait() {
                        tracing::debug!(error = %err, "failed to reap timed-out model query");
                    }
                    return None;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
    let bytes = reader.join().ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Minimal HTTP/1.1 GET client for local model servers (`http://host:port/path`).
pub(crate) fn http_get_body(url: &str) -> Result<String, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// endpoints are supported for local discovery".to_string())?;
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| format!("invalid host '{host_port}': {e}"))?
        .next()
        .ok_or_else(|| format!("could not resolve '{host_port}'"))?;
    let mut stream = TcpStream::connect_timeout(&addr, HTTP_CONNECT_TIMEOUT)
        .map_err(|e| format!("connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut buf = Vec::new();
    stream
        .take(MAX_HTTP_RESPONSE_BYTES as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    let raw = String::from_utf8_lossy(&buf);
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "unexpected HTTP status: {}",
            head.lines().next().unwrap_or("")
        ));
    }
    Ok(body.to_string())
}
