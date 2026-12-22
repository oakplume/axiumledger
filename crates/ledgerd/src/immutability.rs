//! Best-effort filesystem immutability attributes (`chattr +a` / `chattr +i`).

use std::path::Path;

/// Applies append-only protection (`chattr +a`) on Linux; logs a structured warning when unavailable.
pub(crate) fn apply_append_only(path: &Path) {
    apply_chattr_flag(path, "+a", "append-only");
}

/// Removes append-only protection (`chattr -a`) on Linux; logs a structured warning when unavailable.
pub(crate) fn remove_append_only(path: &Path) {
    apply_chattr_flag(path, "-a", "remove-append-only");
}

/// Applies immutability protection (`chattr +i`) on Linux; logs a structured warning when unavailable.
pub(crate) fn apply_immutable(path: &Path) {
    apply_chattr_flag(path, "+i", "immutable");
}

#[cfg(target_os = "linux")]
fn apply_chattr_flag(path: &Path, flag: &str, mode_label: &str) {
    use std::process::Command;

    match Command::new("chattr").arg(flag).arg(path).output() {
        Ok(output) if output.status.success() => {
            tracing::info!(
                path = %path.display(),
                flag,
                mode = mode_label,
                "applied ledger filesystem attribute"
            );
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(
                path = %path.display(),
                flag,
                mode = mode_label,
                status = %output.status,
                stderr = stderr.trim(),
                "chattr failed; continuing without CAP_LINUX_IMMUTABLE enforcement"
            );
        }
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                flag,
                mode = mode_label,
                error = %err,
                "failed to invoke chattr; continuing without filesystem attribute enforcement"
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_chattr_flag(path: &Path, flag: &str, mode_label: &str) {
    tracing::warn!(
        path = %path.display(),
        flag,
        mode = mode_label,
        os = std::env::consts::OS,
        "chattr is only supported on Linux; skipping filesystem attribute"
    );
}
