//! Runs `git` with a deadline, so a hung git (stale lock, dead network mount) can't hang quarry.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

pub enum Failed {
    /// git isn't installed or couldn't start.
    Missing,
    /// git ran and exited non-zero, e.g. not a repo.
    Exit,
    /// git didn't finish in time and was killed.
    TimedOut,
}

fn timeout() -> Duration {
    // QUARRY_GIT_TIMEOUT_MS exists so tests can use a short deadline.
    std::env::var("QUARRY_GIT_TIMEOUT_MS").ok().and_then(|v| v.parse().ok()).map_or(DEFAULT_TIMEOUT, Duration::from_millis)
}

/// Stdout of `git -C dir args...`. On timeout the child is killed and reaped.
pub fn run(dir: &Path, args: &[&str]) -> Result<Vec<u8>, Failed> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failed::Missing)?;
    let mut pipe = child.stdout.take().ok_or(Failed::Missing)?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Failed::TimedOut);
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    if status.success() { Ok(out) } else { Err(Failed::Exit) }
}
