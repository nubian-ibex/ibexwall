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

/// The distributions the project runs its virtual machine tests on, by their
/// `os-release` ID.
const MATRIX: &[&str] = &["fedora", "ubuntu", "debian", "arch", "opensuse"];

/// A plugin that is not listed for a matrix distribution, and why. A plugin
/// is listed where its scenarios pass; where it cannot act, it says so in its
/// own words (ADR-0056).
const NOT_LISTED: &[(&str, &str, &str)] = &[
    ("system.updates", "arch", "no upgrader it knows"),
    ("system.updates", "opensuse", "no upgrader it knows"),
    (
        "vuln.cves",
        "opensuse",
        "no security data it can read offline",
    ),
    ("system.openscap", "arch", "no SCAP content for Arch"),
];

#[test]
fn distros_name_only_known_systems_and_leave_out_only_what_is_explained() {
    let mut checked = 0;
    let mut unused: Vec<(&str, &str)> = NOT_LISTED.iter().map(|(p, d, _)| (*p, *d)).collect();
    for entry in std::fs::read_dir(repo().join("plugins")).unwrap().flatten() {
        let Ok(text) = std::fs::read_to_string(entry.path().join("plugin.toml")) else {
            continue;
        };
        let parsed: ibexwall_proto::Manifest = toml::from_str(&text).unwrap();
        // A plugin with no list (the development echo) fits every system.
        if parsed.distros.is_empty() {
            continue;
        }
        let mut seen = std::collections::BTreeSet::new();
        for distro in &parsed.distros {
            assert!(
                MATRIX.contains(&distro.as_str()),
                "{} lists {distro}, which the project does not test on",
                parsed.id
            );
            assert!(seen.insert(distro), "{} lists {distro} twice", parsed.id);
        }
        for distro in MATRIX {
            if parsed.distros.iter().any(|d| d == distro) {
                continue;
            }
            assert!(
                unused.contains(&(parsed.id.as_str(), *distro)),
                "{} is not listed for {distro} and NOT_LISTED does not say why",
                parsed.id
            );
            unused.retain(|e| *e != (parsed.id.as_str(), *distro));
        }
        checked += 1;
    }
    assert!(checked > 20, "only {checked} manifests were found");
    assert!(
        unused.is_empty(),
        "NOT_LISTED names a plugin that is listed: {unused:?}"
    );
}
