//! Continue-only control for an explicitly pinned Linux debug build.
#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    enclos::update::coordinator::adapters::snapshot::supervise()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("checkpoints require Linux"))
}
