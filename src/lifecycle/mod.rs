//! Lifecycle: sessions, their members, and stopping them (design §8).

pub mod bounded;
pub mod cgroup;
pub mod descriptors;
pub mod inherited;
pub mod listeners;
pub mod look;
pub mod lsof;
pub mod marker;
pub mod members;
pub mod proc;
pub mod process;
pub mod programs;
pub mod ps;
pub mod slice;
pub mod stop;

/// How this host looks at processes: `ps`, `lsof` and `sysctl` on macOS,
/// `/proc` on Linux. Both are compiled on every system, so the tests of each
/// run on either; this is the one place that picks between them.
#[cfg(target_os = "macos")]
pub use lsof as host;
#[cfg(not(target_os = "macos"))]
pub use proc as host;

/// What `host` promises, whichever module it is: each name below, with one
/// signature. Both modules are held to it here on every system, so one that
/// drifts fails to compile on either, not only where it is the host's.
/// `proc` has more, for what only Linux has (another network or PID
/// namespace); callers of `host` use none of it.
mod contract {
    use super::listeners::ListenersError;
    use super::marker::{Held, MarkerError};
    use super::proc::PipeHolders;
    use super::process::{Proc, PsError, Seen};
    use super::programs::ProgramsError;
    use super::{lsof, proc};
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::path::Path;

    type Listeners = Result<Vec<(u32, SocketAddr)>, ListenersError>;
    type Programs = Result<BTreeMap<u32, Vec<String>>, ProgramsError>;
    type Keep = fn(&str) -> bool;

    macro_rules! both {
        ($($name:ident: $ty:ty;)*) => {
            $(
                const _: $ty = lsof::$name;
                const _: $ty = proc::$name;
            )*
        };
    }

    both! {
        processes: fn() -> Result<Vec<Proc>, PsError>;
        seen: fn(u32) -> Result<Option<Seen>, PsError>;
        group_of: fn(u32) -> Result<Option<u32>, PsError>;
        program_files: fn() -> Programs;
        program_name: fn(&Path) -> String;
        tcp_listeners_of: fn(&[u32]) -> Listeners;
        tcp_listeners_at: fn(u16) -> Listeners;
        all_tcp_listeners: fn() -> Listeners;
        tcp_client_owner: fn(SocketAddr, SocketAddr) -> Result<Option<u32>, ListenersError>;
        ephemeral_ports: fn() -> Result<(u16, u16), String>;
        marker_holders: fn(&Path, std::fs::ReadDir, Keep) -> Result<Held, MarkerError>;
        pipe_holders: fn(u64, Option<u64>) -> Result<PipeHolders, String>;
        started_ticks: fn() -> Result<u64, String>;
        port_holders_command: fn(u16) -> String;
    }
}
