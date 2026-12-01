use std::env;
use std::process::ExitCode;

use herdr_veil::{askpass, exec_wrap, mcp, protocol, remote, service, vault_mem};

fn print_usage() {
    eprintln!(
        "herdr-veil {}\n\nUsage:\n  herdr-veil <command> [args...]\n\nCommands:\n  askpass    SUDO_ASKPASS / SSH_ASKPASS / GIT_ASKPASS entrypoint\n  ask        Request an ephemeral secret ref via Herdr.app dialog\n  exec       Inject a one-time ref into a child process with output redaction\n  mcp        Run the MCP stdio server (session-scoped in-memory vault + request_secret)\n  watch      Run the UI-host hc events watcher and on-demand loopback bridge\n  deliver    Deliver stdin payload from UI host to waiting agent-host request\n  meta       Print non-secret request metadata JSON by req_id\n  service    Install, uninstall, or inspect UI-host watcher user service",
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
        Some("watch") => remote::run_watch_stub(),
        Some("deliver") => remote::run_deliver_stub(args),
        Some("meta") => protocol::run_meta_stub(args),
        Some("service") => service::run_stub(args),
        Some(other) => {
            eprintln!("herdr-veil: unknown command '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}
