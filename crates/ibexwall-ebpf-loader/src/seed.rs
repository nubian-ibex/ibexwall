// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! The programs already running when the loader starts. The kernel only
//! learns a program's path at exec, so after a loader restart every
//! running program would match no rule until it was executed again.

use std::path::Path;

use ibexwall_net_common::{EXE_LEN, EXES_MAP};

/// `(pid, path)` for every process under `proc_root` whose executable can
/// be read. A deleted binary and a path that does not fit are skipped: the
/// first no longer names a program, the second could never match a rule.
pub fn running(proc_root: &Path) -> Vec<(u32, [u8; EXE_LEN])> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(target) = std::fs::read_link(entry.path().join("exe")) else {
            continue;
        };
        let bytes = target.as_os_str().as_encoded_bytes();
        if bytes.is_empty() || bytes.len() >= EXE_LEN || bytes.ends_with(b" (deleted)") {
            continue;
        }
        let mut path = [0u8; EXE_LEN];
        path[..bytes.len()].copy_from_slice(bytes);
        found.push((pid, path));
    }
    found
}

/// Writes what is running into the kernel's table; returns how many.
pub fn seed(ebpf: &mut aya::Ebpf, proc_root: &Path) -> anyhow::Result<usize> {
    let map = ebpf
        .map_mut(EXES_MAP)
        .ok_or_else(|| anyhow::anyhow!("map {EXES_MAP} not found"))?;
    let mut exes: aya::maps::HashMap<_, u32, [u8; EXE_LEN]> = map.try_into()?;
    let mut count = 0;
    for (pid, path) in running(proc_root) {
        if exes.insert(&pid, &path, 0).is_ok() {
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn running_programs_are_read_and_the_unusable_skipped() {
        let root = std::env::temp_dir().join(format!("ibexwall-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (pid, exe) in [
            ("100", Some("/usr/bin/curl")),
            ("200", Some("/tmp/gone (deleted)")),
            ("300", None),
            ("self", Some("/usr/bin/not-a-pid")),
        ] {
            std::fs::create_dir_all(root.join(pid)).unwrap();
            if let Some(exe) = exe {
                symlink(exe, root.join(pid).join("exe")).unwrap();
            }
        }
        let long = format!("/{}", "a".repeat(EXE_LEN));
        std::fs::create_dir_all(root.join("400")).unwrap();
        symlink(&long, root.join("400").join("exe")).unwrap();

        let found = running(&root);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, 100);
        assert_eq!(&found[0].1[..13], b"/usr/bin/curl");
        assert_eq!(found[0].1[13], 0);
    }
}
