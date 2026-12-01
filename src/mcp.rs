//! MCP stdio server exposing the `request_secret` tool to coding agents.

use std::process::ExitCode;

/// Name of the MCP tool exposed to agents.
pub const REQUEST_SECRET_TOOL: &str = "request_secret";

pub fn run_stub() -> ExitCode {
    eprintln!("herdr-veil mcp: not implemented yet (skeleton)");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_name_matches_spec() {
        assert_eq!(REQUEST_SECRET_TOOL, "request_secret");
    }
}
