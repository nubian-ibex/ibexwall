// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! A child process with a deadline. Applying, confirming and rolling back a
//! change share one permit, so a child that never returns would also keep the
//! rollback that exists to undo a change that cut the network. `output()`
//! waits forever; this waits as long as it is told, then kills the child.

use std::io::{self, Read as _};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// For a command that answers at once: `is-active`, `nft list`.
pub const QUICK: Duration = Duration::from_secs(30);
/// For one that may legitimately take a while: restarting a service waits for
/// its stop and its start, 90 s each by default in systemd.
pub const SERVICE: Duration = Duration::from_secs(240);
/// For a command a plugin asked for, or the transient executor unit.
pub const PLUGIN: Duration = Duration::from_secs(600);

pub trait OutputWithin {
    /// Like `Command::output`, but a child still running after `limit` is
    /// killed and the result is a `TimedOut` error. Standard input is closed.
    fn output_within(&mut self, limit: Duration) -> io::Result<Output>;
}

impl OutputWithin for Command {
    fn output_within(&mut self, limit: Duration) -> io::Result<Output> {
        let mut child = self
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Both pipes are drained while we wait: a child that fills a pipe
        // buffer would otherwise block and never exit.
        let drain = |pipe: Option<Box<dyn io::Read + Send>>| {
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                if let Some(mut pipe) = pipe {
                    let _ = pipe.read_to_end(&mut bytes);
                }
                bytes
            })
        };
        let out = drain(child.stdout.take().map(|p| Box::new(p) as _));
        let err = drain(child.stderr.take().map(|p| Box::new(p) as _));
        let deadline = Instant::now() + limit;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                // The readers are left to end by themselves when the pipes
                // close: a grandchild may still hold them open.
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("did not finish within {} s", limit.as_secs()),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        Ok(Output {
            status,
            stdout: out.join().unwrap_or_default(),
            stderr: err.join().unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_that_never_returns_is_killed_at_the_deadline() {
        let started = Instant::now();
        let error = Command::new("sleep")
            .arg("30")
            .output_within(Duration::from_millis(200))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn what_a_child_prints_comes_back() {
        let output = Command::new("sh")
            .args(["-c", "echo out; echo err >&2; exit 3"])
            .output_within(QUICK)
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(output.stdout, b"out\n");
        assert_eq!(output.stderr, b"err\n");
    }

    #[test]
    fn a_lot_of_output_does_not_block_the_child() {
        let output = Command::new("sh")
            .args(["-c", "head -c 3000000 /dev/zero"])
            .output_within(QUICK)
            .unwrap();
        assert_eq!(output.stdout.len(), 3_000_000);
    }
}
