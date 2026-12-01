use std::env;
use std::process::ExitCode;

use herdr_veil::{askpass, daemon, exec_wrap, mcp, protocol, remote, vault_mem};

fn print_usage() {
    eprintln!(
        "herdr-veil {}\n\nUsage:\n  herdr-veil <command> [args...]\n\nCommands:\n  askpass    SUDO_ASKPASS / SSH_ASKPASS / GIT_ASKPASS entrypoint\n  ask        Request an ephemeral secret ref via Herdr.app dialog\n  exec       Inject a one-time ref into a child process with output redaction\n  mcp        Run the MCP stdio server exposing request_secret\n  daemon     Run the agent-host ephemeral in-memory ref daemon\n  watch      Run the UI-host hc events watcher and loopback bridge\n  deliver    Deliver stdin payload from UI host to waiting agent-host request\n  meta       Print non-secret request metadata JSON by req_id",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("-h" | "--help" | "help") | None => {
            print_usage();
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            println!("herdr-veil {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("askpass") => askpass::run_stub(args),
        Some("ask") => vault_mem::run_ask_stub(args),
        Some("exec") => exec_wrap::run_stub(args),
        Some("mcp") => mcp::run_stub(),
        Some("daemon") => daemon::run_stub(),
        Some("watch") => remote::run_watch_stub(),
        Some("deliver") => remote::run_deliver_stub(args),
        Some("meta") => protocol::run_meta_stub(args),
        Some(other) => {
            eprintln!("herdr-veil: unknown command '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}
