// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(clippy::unwrap_used)]

//! The daemon's command line. A question about the program, or a mistyped
//! option, must never take the socket of the service that is running.

use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Runs `ibexwalld` under a sandbox root that already has a socket file, and
/// says whether that file survived.
fn run(args: &[&str]) -> (Option<Output>, bool) {
    static RUNS: AtomicU32 = AtomicU32::new(0);
    let root = std::env::temp_dir().join(format!(
        "ibx-args-{}-{}",
        std::process::id(),
        RUNS.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let socket = root.join("run/ibexwall/core.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    std::fs::write(&socket, "the running service").unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_ibexwalld"))
        .args(args)
        .env(ibexwall_proto::names::ENV_ROOT, &root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = if child.try_wait().unwrap().is_some() {
        Some(child.wait_with_output().unwrap())
    } else {
        // It started serving.
        child.kill().unwrap();
        child.wait().unwrap();
        None
    };
    let kept = std::fs::read_to_string(&socket).is_ok_and(|t| t == "the running service");
    let _ = std::fs::remove_dir_all(&root);
    (output, kept)
}

#[test]
fn version_and_help_only_print() {
    for (args, expected) in [
        (
            ["--version"],
            concat!("ibexwalld ", env!("CARGO_PKG_VERSION")),
        ),
        (["-V"], concat!("ibexwalld ", env!("CARGO_PKG_VERSION"))),
        (["--help"], "usage: ibexwalld"),
        (["-h"], "usage: ibexwalld"),
    ] {
        let (output, kept) = run(&args);
        let output = output.unwrap_or_else(|| panic!("{args:?} started a daemon"));
        assert!(output.status.success(), "{args:?}: {output:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains(expected), "{args:?} printed {text:?}");
        assert!(kept, "{args:?} took the socket");
    }
}

#[test]
fn anything_else_is_refused() {
    for args in [
        &["--verison"][..],
        &["status"],
        &["--dev-key"],
        &["--cleanup", "--dry-run"],
        &["--dev-key=/nowhere", "--version"],
    ] {
        let (output, kept) = run(args);
        let output = output.unwrap_or_else(|| panic!("{args:?} started a daemon"));
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("usage: ibexwalld"), "{args:?} said {text:?}");
        assert!(kept, "{args:?} took the socket");
    }
}
