use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn main() -> ExitCode {
    let stop = Arc::new(AtomicBool::new(false));
    let signal_stop = Arc::clone(&stop);
    if let Err(err) = ctrlc::set_handler(move || {
        signal_stop.store(true, Ordering::Release);
    }) {
        eprintln!("axiomledger: warning: failed to install Ctrl+C handler: {err}");
    }
    harness_cli::run_from_args_with_stop(&stop)
}
