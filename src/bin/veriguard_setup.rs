#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use clap::Parser;
use veriguard::setup_server::{run_setup_wizard, SetupServerOptions};

#[derive(Debug, Parser)]
#[command(
    name = "veriguard-setup",
    version,
    about = "One-click Windows setup wizard for VeriGuard"
)]
struct SetupCli {
    /// Local TCP port on 127.0.0.1 (0 chooses an available port automatically)
    #[arg(long, default_value_t = 0)]
    port: u16,

    /// Do not automatically launch the system browser
    #[arg(long, default_value_t = false)]
    no_open: bool,
}

fn main() {
    let cli = SetupCli::parse();
    if let Err(err) = run_setup_wizard(SetupServerOptions {
        port: cli.port,
        open_browser: !cli.no_open,
    }) {
        eprintln!("[VeriGuard Setup] {err}");
        std::process::exit(1);
    }
}
