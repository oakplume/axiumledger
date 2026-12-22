use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn main() -> std::process::ExitCode {
    let stop = Arc::new(AtomicBool::new(false));
    let signal_stop = Arc::clone(&stop);
    if let Err(err) = ctrlc::set_handler(move || {
        signal_stop.store(true, Ordering::Release);
    }) {
        eprintln!("verus-oracle: warning: failed to install Ctrl+C handler: {err}");
    }
    verus_oracle::run_with_args(std::env::args_os(), &stop)
}
