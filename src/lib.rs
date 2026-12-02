//! Ephemeral, zero-storage blind secret handoff for Herdr (`herdr-app` + `herdr-core`).

#[global_allocator]
static ZEROIZING_GLOBAL_ALLOC: os_priv::ZeroizingSystemAlloc = os_priv::ZeroizingSystemAlloc;

#[forbid(unsafe_code)]
pub mod askpass;
#[forbid(unsafe_code)]
pub mod exec_wrap;
#[forbid(unsafe_code)]
pub mod ipc;
#[forbid(unsafe_code)]
pub mod mcp;
pub mod os_priv;
#[forbid(unsafe_code)]
pub mod protocol;
#[forbid(unsafe_code)]
pub mod remote;
#[forbid(unsafe_code)]
pub mod service;
#[forbid(unsafe_code)]
pub mod status;
#[forbid(unsafe_code)]
pub mod vault_mem;
#[forbid(unsafe_code)]
pub mod watch;
