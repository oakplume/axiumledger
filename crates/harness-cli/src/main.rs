fn main() {
    if let Err(err) = harness_cli::run_from_args() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
