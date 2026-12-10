// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a plugin may write is checked against every shipped manifest: no
//! plugin may be allowed to write where the system keeps its programs, or a
//! plan could replace one with a file of its own.

use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Directories a plugin must never be allowed to write into whole.
const PROGRAM_DIRS: &[&str] = &[
    "/",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/libexec",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
];

#[test]
fn no_manifest_may_write_where_the_system_keeps_its_programs() {
    let mut checked = 0;
    for entry in std::fs::read_dir(repo().join("plugins")).unwrap().flatten() {
        let manifest = entry.path().join("plugin.toml");
        let Ok(text) = std::fs::read_to_string(&manifest) else {
            continue;
        };
        let parsed: ibexwall_proto::Manifest = toml::from_str(&text).unwrap();
        for path in &parsed.privileges.write_paths {
            let trimmed = path.trim_end_matches('/');
            let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
            assert!(
                !PROGRAM_DIRS.contains(&trimmed),
                "{} may write to {path}",
                parsed.id
            );
        }
        checked += 1;
    }
    assert!(checked > 20, "only {checked} manifests were found");
}
