// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! Operation execution, snapshot manifests and inverses. Shared by the
//! core (which plans, snapshots and audits) and the `ibexwall-exec`
//! helper that runs inside a transient unit whose `ReadWritePaths` are
//! limited to one transaction (ADR-0026).

use crate::deadline::OutputWithin as _;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};

use ibexwall_proto::{Op, UnitAction};

/// One snapshot entry; inverses replay them backwards.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnapshotEntry {
    File {
        op_index: usize,
        path: String,
        /// None: the file did not exist.
        prior: Option<PriorFile>,
    },
    /// The path was a symlink before the transaction: rollback puts the
    /// link back, not a copy of what it pointed to.
    Symlink {
        op_index: usize,
        path: String,
        target: String,
    },
    Unit {
        op_index: usize,
        unit: String,
        enabled: String,
        active: bool,
        /// The forward op restarted the unit, so rollback restarts it
        /// again once the files it reads are restored.
        #[serde(default)]
        restarted: bool,
    },
    Sysctl {
        op_index: usize,
        key: String,
        prior: Option<String>,
    },
    /// Chains an `nft.fragment` replaced, with what each held before.
    Nft {
        op_index: usize,
        chains: Vec<NftChainPrior>,
    },
    /// A firewall manager whose files a firewall.adapter op changes:
    /// after the files are restored it is told to re-read them.
    Firewall { op_index: usize, backend: String },
    /// Ops without a system inverse (exec).
    NoInverse { op_index: usize },
    /// A symmetric exec the manifest declared: re-run in the rollback's
    /// second pass, after the files are restored.
    Reload {
        op_index: usize,
        #[serde(flatten)]
        exec: ReloadExec,
    },
}

/// A chain's definition before a transaction (`None`: it did not exist).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftChainPrior {
    pub name: String,
    pub prior: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriorFile {
    /// File name inside the snapshot directory.
    pub blob: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub tx: String,
    pub entries: Vec<SnapshotEntry>,
}

/// An allowlisted exec that is its own inverse, re-run by the rollback
/// after the files are restored (a manager told to re-read its directory).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReloadExec {
    pub path: String,
    pub args: Vec<String>,
}

/// Errors from executing one operation (validation lives in the core).
#[derive(Debug, thiserror::Error)]
pub enum OpError {
    #[error("op `{op}` has no executor yet ({detail})")]
    NotImplemented {
        op: &'static str,
        detail: &'static str,
    },
    #[error("system-level executors are disabled while running under IBEXWALL_ROOT")]
    SandboxBlocked,
    #[error("invalid {field}: {reason}")]
    Invalid { field: &'static str, reason: String },
}

/// Parent directories a set of ops needs to write to (deduped, sorted) —
/// the `ReadWritePaths` of the transient executor unit.
pub fn write_directories(ops: &[Op]) -> Vec<String> {
    let mut dirs: std::collections::BTreeSet<String> = Default::default();
    for op in ops {
        let path: String = match op {
            Op::FileWrite { path, .. } | Op::FileRemove { path } => path.clone(),
            Op::TlsKeyPair {
                cert_path,
                key_path,
                ..
            } => {
                for path in [cert_path, key_path] {
                    if let Some(parent) = Path::new(path).parent() {
                        dirs.insert(parent.to_string_lossy().into_owned());
                    }
                }
                continue;
            }
            // The browser policy executor writes one known file per
            // browser; its directory must be writable in the unit too.
            Op::BrowserPolicy { browser, .. } => match crate::browser::target(browser) {
                Some(target) => target.path.to_string(),
                None => continue,
            },
            // ufw rewrites its own files and takes the xtables lock; the
            // executor unit needs both (its /run is read-only otherwise).
            Op::FirewallAdapter { backend, .. } if backend == "ufw" => {
                for path in firewall_write_paths("ufw") {
                    dirs.insert(path);
                }
                continue;
            }
            // `systemctl enable` and `disable` hand units that also ship a
            // SysV script to `systemd-sysv-install` (update-rc.d on Debian
            // and Ubuntu), and that client-side helper rewrites the rc
            // symlinks itself. Only directories that exist are opened.
            Op::SystemdUnit {
                action: ibexwall_proto::UnitAction::Enable | ibexwall_proto::UnitAction::Disable,
                ..
            } => {
                dirs.extend(sysv_rc_directories());
                continue;
            }
            // Likewise one override file per Flatpak application.
            Op::FlatpakOverride { app_id, .. } => match crate::flatpak::override_path(app_id) {
                Some(path) => path,
                None => continue,
            },
            _ => continue,
        };
        if let Some(parent) = Path::new(&path).parent() {
            let parent = parent.to_string_lossy();
            if !parent.is_empty() {
                dirs.insert(parent.into_owned());
            }
        }
    }
    dirs.into_iter().collect()
}

/// The SysV runlevel directories that exist on this machine (Debian and
/// Ubuntu): where `systemd-sysv-install` rewrites symlinks when a unit that
/// also ships an init script is enabled or disabled.
pub fn sysv_rc_directories() -> Vec<String> {
    ["0", "1", "2", "3", "4", "5", "6", "S"]
        .iter()
        .map(|level| format!("/etc/rc{level}.d"))
        .filter(|dir| Path::new(dir).is_dir())
        .collect()
}

/// Executes one operation against the system bundle.
pub fn execute(op: &Op, sys: &crate::SysBundle) -> Result<()> {
    match op {
        Op::FileWrite {
            path,
            content,
            mode,
            owner,
            group,
        } => {
            let mode = parse_mode(mode).ok_or_else(|| OpError::Invalid {
                field: "mode",
                reason: format!("`{mode}` is not octal"),
            })?;
            let uid = resolve_user(owner)?;
            let gid = resolve_group(group)?;
            // Ownership changes need root; unprivileged sandbox runs
            // keep the creating user's ownership.
            let owner = if crate::current_uid() == 0 {
                Some((uid, gid))
            } else {
                None
            };
            // Drop-in directories may legitimately not exist yet
            // (e.g. resolved.conf.d on minimal systems).
            if let Some(parent) = Path::new(path).parent() {
                sys.fs.create_dir_all(parent).map_err(anyhow::Error::from)?;
            }
            sys.fs
                .write_atomic(Path::new(path), content.as_bytes(), mode, owner)
                .map_err(anyhow::Error::from)
                .with_context(|| format!("writing {path}"))?;
            Ok(())
        }
        Op::FileRemove { path } => {
            sys.fs
                .remove(Path::new(path))
                .map_err(anyhow::Error::from)?;
            Ok(())
        }
        Op::TlsKeyPair {
            cert_path,
            key_path,
            hosts,
            days,
            key_group,
        } => {
            let gid = resolve_group(key_group)?;
            let pair = crate::tls::generate(hosts, *days, sys.clock.unix_now())?;
            let as_root = crate::current_uid() == 0;
            if let Some(parent) = Path::new(key_path).parent() {
                sys.fs.create_dir_all(parent).map_err(anyhow::Error::from)?;
            }
            // The key first, readable by its group only; the certificate is public.
            sys.fs
                .write_atomic(
                    Path::new(key_path),
                    pair.key_pem.as_bytes(),
                    0o640,
                    as_root.then_some((0, gid)),
                )
                .map_err(anyhow::Error::from)
                .with_context(|| format!("writing {key_path}"))?;
            sys.fs
                .write_atomic(
                    Path::new(cert_path),
                    pair.cert_pem.as_bytes(),
                    0o644,
                    as_root.then_some((0, 0)),
                )
                .map_err(anyhow::Error::from)
                .with_context(|| format!("writing {cert_path}"))?;
            Ok(())
        }
        Op::SystemdUnit { unit, action, now } => {
            let now = now.unwrap_or(true);
            sys.systemd.apply(unit, *action, now)?;
            Ok(())
        }
        Op::SysctlSet { key, value } => {
            sys.sysctl.set(key, value)?;
            Ok(())
        }
        Op::Exec { path, args } => {
            if !sys.allow_system_executors {
                return Err(OpError::SandboxBlocked.into());
            }
            // `.output()` drains both pipes: `.status()` with piped
            // stdio deadlocks once the child fills the pipe buffer.
            let output = Command::new(path)
                .args(args)
                .output_within(crate::deadline::PLUGIN)
                .with_context(|| format!("spawning {path}"))?;
            if !output.status.success() {
                bail!(
                    "exec {path} failed with {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            Ok(())
        }
        Op::NftFragment { fragment } => {
            if !sys.allow_system_executors {
                return Err(OpError::SandboxBlocked.into());
            }
            let fragment = parse_fragment(fragment)?;
            sys.nft.apply(&fragment)
        }
        Op::FirewallAdapter { backend, action } => {
            if !sys.allow_system_executors {
                return Err(OpError::SandboxBlocked.into());
            }
            let (backend, action) = parse_firewall(backend, action)?;
            for argv in ibexwall_firewall::argv(backend, &action) {
                sys.runner.run(&argv)?;
            }
            Ok(())
        }
        Op::DnsBackend { .. } => Err(not_implemented("dns.backend", "adapter lands in F3")),
        Op::FlatpakOverride { app_id, args } => {
            let path = crate::flatpak::override_path(app_id).ok_or_else(|| OpError::Invalid {
                field: "flatpak.override",
                reason: format!("`{app_id}` is not an application id"),
            })?;
            if !crate::flatpak::args_allowed(args) {
                return Err(OpError::Invalid {
                    field: "flatpak.override",
                    reason: "only --unshare=network is supported".into(),
                }
                .into());
            }
            let path = Path::new(&path);
            let existing = sys
                .fs
                .read(path)
                .ok()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
            let content = crate::flatpak::unshare_network(existing.as_deref());
            // Already blocked: leave the file (and its mtime) alone.
            if existing.as_deref() == Some(content.as_str()) {
                return Ok(());
            }
            if let Some(parent) = path.parent() {
                sys.fs.create_dir_all(parent).map_err(anyhow::Error::from)?;
            }
            sys.fs
                .write_atomic(path, content.as_bytes(), 0o644, None)
                .map_err(anyhow::Error::from)?;
            Ok(())
        }
        Op::SnapInterface { .. } => Err(not_implemented("snap.interface", "lands in F4")),
        Op::BrowserPolicy { browser, policy } => {
            let target = crate::browser::target(browser).ok_or_else(|| OpError::Invalid {
                field: "browser.policy",
                reason: format!("unknown browser `{browser}`"),
            })?;
            if &serde_json::from_str::<serde_json::Value>(target.content).map_err(|_| {
                OpError::Invalid {
                    field: "browser.policy",
                    reason: "internal policy content is not JSON".into(),
                }
            })? != policy
            {
                return Err(OpError::Invalid {
                    field: "browser.policy",
                    reason: "only the exact disable-DoH policy may be written".into(),
                }
                .into());
            }
            let path = std::path::Path::new(target.path);
            if let Ok(existing) = sys.fs.read(path)
                && !existing.is_empty()
                && !crate::browser::is_ours(browser, &existing)
            {
                // Firefox's file name is fixed: never touch an
                // administrator's policy file.
                return Err(OpError::Invalid {
                    field: "browser.policy",
                    reason: format!("{} already has a policy file", target.path),
                }
                .into());
            }
            if let Some(parent) = path.parent() {
                sys.fs.create_dir_all(parent).map_err(anyhow::Error::from)?;
            }
            sys.fs
                .write_atomic(path, target.content.as_bytes(), 0o644, None)
                .map_err(anyhow::Error::from)?;
            Ok(())
        }
        Op::NmSetting { .. } => Err(not_implemented("nm.setting", "lands in F3")),
        Op::PackageInstall { .. } => Err(not_implemented(
            "package.install",
            "PackageKit flow lands in F7",
        )),
    }
}

/// What a `firewall.adapter` op must be, or why it is refused.
pub fn parse_firewall(
    backend: &str,
    action: &serde_json::Value,
) -> Result<(
    ibexwall_firewall::Backend,
    ibexwall_firewall::FirewallAction,
)> {
    let backend =
        ibexwall_firewall::Backend::from_name(backend).ok_or_else(|| OpError::Invalid {
            field: "firewall.adapter",
            reason: format!("unknown backend `{backend}`"),
        })?;
    let action: ibexwall_firewall::FirewallAction = serde_json::from_value(action.clone())
        .map_err(|e| OpError::Invalid {
            field: "firewall.adapter",
            reason: e.to_string(),
        })?;
    ibexwall_firewall::validate(backend, &action).map_err(|e| OpError::Invalid {
        field: "firewall.adapter",
        reason: e.to_string(),
    })?;
    Ok((backend, action))
}

/// The paths a manager's tool needs to write, for the executor unit.
pub fn firewall_write_paths(backend: &str) -> Vec<String> {
    match backend {
        "ufw" => vec!["/etc/ufw".into(), "/run/xtables.lock".into()],
        _ => vec![],
    }
}

fn not_implemented(op: &'static str, detail: &'static str) -> anyhow::Error {
    OpError::NotImplemented { op, detail }.into()
}

fn parse_mode(mode: &str) -> Option<u32> {
    u32::from_str_radix(mode, 8).ok().filter(|m| *m <= 0o7777)
}

fn resolve_user(owner: &str) -> Result<u32> {
    match owner {
        "root" => Ok(0),
        numeric => Ok(numeric.parse::<u32>().map_err(|_| OpError::Invalid {
            field: "owner",
            reason: format!("`{owner}`: only `root` or a numeric uid in F1"),
        })?),
    }
}

/// Groups IbexWall itself creates (packaging/sysusers.d) that a file may be
/// given by name: the assistants' group reads the MCP access settings. Any
/// other name is refused, so an op cannot hand a file to a group of its choice.
const NAMED_GROUPS: &[&str] = &["ibexwall-assistants", "ibexwall-mcp"];

/// `root`, a numeric gid or one of IbexWall's own groups.
pub fn group_allowed(group: &str) -> bool {
    group == "root" || NAMED_GROUPS.contains(&group) || group.parse::<u32>().is_ok()
}

/// File ownership a plugin may set: `root` or unset, nothing else.
pub fn owner_allowed(owner: &str) -> bool {
    owner.is_empty() || owner == "root"
}

/// File group a plugin may set: `root`, unset, or one of IbexWall's own
/// groups. An arbitrary numeric gid would let a plugin hand a file to
/// any group on the machine.
pub fn named_group_allowed(group: &str) -> bool {
    group.is_empty() || group == "root" || NAMED_GROUPS.contains(&group)
}

/// The gid of a group named in `/etc/group`, if it exists.
pub fn group_id(name: &str) -> Option<u32> {
    gid_in(&std::fs::read_to_string("/etc/group").ok()?, name)
}

fn gid_in(group_file: &str, name: &str) -> Option<u32> {
    group_file.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == name).then_some(())?;
        fields.nth(1)?.parse().ok()
    })
}

fn resolve_group(group: &str) -> Result<u32> {
    match group {
        "root" => Ok(0),
        named if NAMED_GROUPS.contains(&named) => {
            let file = std::fs::read_to_string("/etc/group").unwrap_or_default();
            Ok(gid_in(&file, named).ok_or_else(|| OpError::Invalid {
                field: "group",
                reason: format!("`{named}` does not exist on this machine"),
            })?)
        }
        numeric => Ok(numeric.parse::<u32>().map_err(|_| OpError::Invalid {
            field: "group",
            reason: format!("`{group}`: `root`, one of IbexWall's own groups, or a numeric gid"),
        })?),
    }
}

/// Parses the typed fragment a plugin proposed.
pub fn parse_fragment(value: &serde_json::Value) -> Result<crate::Fragment> {
    let fragment: crate::Fragment =
        serde_json::from_value(value.clone()).map_err(|e| OpError::Invalid {
            field: "nft.fragment",
            reason: e.to_string(),
        })?;
    fragment.validate().map_err(|e| OpError::Invalid {
        field: "nft.fragment",
        reason: e.to_string(),
    })?;
    Ok(fragment)
}

/// Reads a snapshot manifest and applies the inverses in reverse order.
/// `snapshot_root` is the directory that contains `<tx>/manifest.json`
/// and `<tx>/files/`.
/// Why the inverses run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RollbackFor {
    /// Undoing a change: the machine goes back to how it was.
    #[default]
    Undo,
    /// The package is being removed: as `Undo`, but IbexWall's own units
    /// are not started again, since their files are about to go (and may
    /// already be unusable, as when the SELinux module left first).
    Uninstall,
}

pub fn apply_snapshot_inverses(
    sys: &crate::SysBundle,
    snapshot_root: &Path,
    manifest: &SnapshotManifest,
) -> Result<()> {
    apply_snapshot_inverses_for(sys, snapshot_root, manifest, RollbackFor::Undo)
}

/// Whether the inverses leave this unit alone.
fn leave_alone(unit: &str, purpose: RollbackFor) -> bool {
    purpose == RollbackFor::Uninstall && unit.starts_with("ibexwall")
}

/// Whether the system had `unit` when it was changed and has it no more.
fn uninstalled(sys: &crate::SysBundle, unit: &str, before: &str) -> bool {
    serde_json::from_str::<crate::Enabled>(before)
        .is_ok_and(|before| before != crate::Enabled::NotFound)
        && sys
            .systemd
            .snapshot(unit)
            .is_ok_and(|now| now.enabled == crate::Enabled::NotFound)
}

pub fn apply_snapshot_inverses_for(
    sys: &crate::SysBundle,
    snapshot_root: &Path,
    manifest: &SnapshotManifest,
    purpose: RollbackFor,
) -> Result<()> {
    // Every inverse is attempted: one failure must not skip the rest and
    // leave the machine half-restored, and the errors are reported
    // together so nothing stays silently changed.
    let mut errors: Vec<String> = Vec::new();
    let dir = snapshot_root.join(&manifest.tx);

    macro_rules! attempt {
        ($what:expr, $step:expr) => {
            match $step {
                Ok(()) => {}
                Err(err) => errors.push(format!("{}: {:#}", $what, err)),
            }
        };
    }

    // A unit uninstalled since the change (systemd-resolved, removed after
    // Secure DNS was applied) has no state to put back: that failure must not
    // keep the rest of the undo from being recorded.
    macro_rules! unless_uninstalled {
        ($what:expr, $unit:expr, $before:expr, $step:expr) => {
            if let Err(err) = $step
                && !uninstalled(sys, $unit, $before)
            {
                errors.push(format!("{}: {:#}", $what, err));
            }
        };
    }

    for entry in manifest.entries.iter().rev() {
        match entry {
            SnapshotEntry::File { path, prior, .. } => {
                let what = format!("restore {path}");
                match prior {
                    Some(prior_file) => attempt!(
                        what,
                        (|| -> Result<()> {
                            let content = std::fs::read(dir.join("files").join(&prior_file.blob))?;
                            let digest = hex::encode(Sha256::digest(&content));
                            if digest != prior_file.sha256 {
                                bail!("snapshot blob integrity failure for {path}");
                            }
                            sys.fs.write_atomic(
                                Path::new(path),
                                &content,
                                prior_file.mode,
                                Some((prior_file.uid, prior_file.gid)),
                            )?;
                            Ok(())
                        })()
                    ),
                    None => attempt!(what, sys.fs.remove(Path::new(path))),
                }
            }
            SnapshotEntry::Symlink { path, target, .. } => attempt!(
                format!("restore symlink {path}"),
                sys.fs
                    .restore_symlink(Path::new(path), Path::new(target))
                    .map_err(anyhow::Error::from)
            ),
            SnapshotEntry::Unit {
                unit,
                enabled,
                active,
                ..
            } if !leave_alone(unit, purpose) => {
                unless_uninstalled!(
                    format!("restore unit {unit}"),
                    unit,
                    enabled,
                    (|| -> Result<()> {
                        let enabled: crate::Enabled = serde_json::from_str(enabled)?;
                        // Put back only what the transaction changed: touching the
                        // enablement of a unit that was merely restarted would fail
                        // on units whose enablement the init scripts own (Ubuntu's
                        // `ssh.service`, with its socket) and gains nothing.
                        let mut now = sys.systemd.snapshot(unit)?;
                        // A masked unit refuses enable and disable, so
                        // unmask it first when it is masked now but was
                        // not before the transaction.
                        if now.enabled == crate::Enabled::Masked
                            && enabled != crate::Enabled::Masked
                        {
                            sys.systemd.apply(unit, UnitAction::Unmask, false)?;
                            now = sys.systemd.snapshot(unit)?;
                        }
                        let enable_differs = now.enabled != enabled;
                        match enabled {
                            crate::Enabled::Enabled if enable_differs => {
                                sys.systemd.apply(unit, UnitAction::Enable, false)?;
                            }
                            crate::Enabled::Disabled if enable_differs => {
                                sys.systemd.apply(unit, UnitAction::Disable, false)?;
                            }
                            crate::Enabled::Masked if enable_differs => {
                                sys.systemd.apply(unit, UnitAction::Stop, false)?;
                                sys.systemd.apply(unit, UnitAction::Mask, false)?;
                            }
                            // The unit did not exist before: the file is removed
                            // later in this pass, and an enablement link left
                            // behind would dangle. Disable while the file is
                            // still there.
                            crate::Enabled::NotFound if now.enabled == crate::Enabled::Enabled => {
                                sys.systemd.apply(unit, UnitAction::Disable, false)?;
                            }
                            _ => {}
                        }
                        // A job still on its way up is running too.
                        let running = now.active || sys.systemd.starting(unit);
                        if running != *active {
                            let action = if *active {
                                sys.systemd.reset_failed(unit);
                                UnitAction::Start
                            } else {
                                UnitAction::Stop
                            };
                            sys.systemd.apply(unit, action, false)?;
                        }
                        Ok(())
                    })()
                );
            }
            SnapshotEntry::Sysctl { key, prior, .. } => {
                if let Some(value) = prior {
                    attempt!(
                        format!("restore sysctl {key} = {value}"),
                        sys.sysctl.set(key, value)
                    );
                }
            }
            SnapshotEntry::Nft { chains, .. } => {
                for chain in chains {
                    attempt!(
                        format!("restore nft chain {}", chain.name),
                        sys.nft.restore(&chain.name, chain.prior.as_ref())
                    );
                }
            }
            SnapshotEntry::Firewall { .. }
            | SnapshotEntry::NoInverse { .. }
            | SnapshotEntry::Reload { .. }
            | SnapshotEntry::Unit { .. } => {}
        }
    }
    // Second pass: services restarted by the transaction pick up the
    // restored files. Only units that were running before are restarted;
    // a stopped one was already stopped by the first pass. Reload and
    // firewall re-reads run here too, after the files are back.
    for entry in &manifest.entries {
        match entry {
            SnapshotEntry::Unit {
                unit,
                enabled,
                active: true,
                restarted: true,
                ..
            } if !leave_alone(unit, purpose) => {
                sys.systemd.reset_failed(unit);
                unless_uninstalled!(
                    format!("restart {unit}"),
                    unit,
                    enabled,
                    sys.systemd.apply(unit, UnitAction::Restart, false)
                );
            }
            SnapshotEntry::Reload { exec, .. } => {
                attempt!(
                    format!("re-run {} {}", exec.path, exec.args.join(" ")),
                    execute(
                        &Op::Exec {
                            path: exec.path.clone(),
                            args: exec.args.clone(),
                        },
                        sys,
                    )
                );
            }
            SnapshotEntry::Firewall { backend, .. } => {
                let Some(backend) = ibexwall_firewall::Backend::from_name(backend) else {
                    continue;
                };
                // A reload neither turns a just-enabled ufw off nor a
                // just-disabled one on: follow the restored configuration
                // (ADR-0046).
                let ufw_was = if backend == ibexwall_firewall::Backend::Ufw {
                    sys.fs
                        .read(Path::new("/etc/ufw/ufw.conf"))
                        .ok()
                        .and_then(|bytes| {
                            ibexwall_firewall::parse::ufw_enabled(&String::from_utf8_lossy(&bytes))
                        })
                } else {
                    None
                };
                let mut reload_error: Option<anyhow::Error> = None;
                let was_off = ufw_was == Some(false);
                // A firewalld this rollback stops (the transaction started
                // it) reads the restored files when it starts again;
                // asking it to reload fails.
                let stopped = backend == ibexwall_firewall::Backend::Firewalld
                    && manifest.entries.iter().any(|entry| {
                        matches!(entry, SnapshotEntry::Unit { unit, active: false, .. }
                            if unit == "firewalld.service")
                    });
                let argv = if was_off {
                    Some(vec![
                        ibexwall_firewall::action::UFW.to_string(),
                        "disable".into(),
                    ])
                } else if stopped {
                    None
                } else {
                    ibexwall_firewall::reload_argv(backend)
                };
                if let Some(argv) = argv {
                    // A running ufw re-reads the restored rules; one that
                    // is off refuses a reload, which is fine: the enable
                    // below reads them.
                    if ufw_was == Some(true) {
                        reload_error = sys.runner.run(&argv).err();
                    } else {
                        attempt!(format!("restore {backend:?}"), sys.runner.run(&argv));
                    }
                }
                if ufw_was == Some(true) {
                    // The enable re-reads the rules, so it settles a reload
                    // that failed only because ufw was off; when it fails
                    // too, the reload error is part of the story.
                    let enabled = sys.runner.run(&[
                        ibexwall_firewall::action::UFW.to_string(),
                        "--force".into(),
                        "enable".into(),
                    ]);
                    if let Err(err) = enabled {
                        let before = reload_error
                            .map(|e| format!(" (reload also failed: {e:#})"))
                            .unwrap_or_default();
                        errors.push(format!("turn ufw on again: {err:#}{before}"));
                    }
                }
            }
            _ => {}
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "rollback completed with errors: {}",
            errors.join("; ")
        ))
    }
}

/// SHA-256 of the serialized ops, for audit entries.
pub fn ops_digest(ops: &[Op]) -> String {
    let bytes = serde_jcs::to_vec(ops).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_root_numbers_and_ibexwalls_own_groups_can_own_a_file() {
        let groups = "root:x:0:\nibexwall-assistants:x:981:ana,bob\nwheel:x:10:\n";
        assert_eq!(gid_in(groups, "ibexwall-assistants"), Some(981));
        assert_eq!(gid_in(groups, "ibexwall-mcp"), None);
        assert_eq!(resolve_group("root").unwrap(), 0);
        assert_eq!(resolve_group("42").unwrap(), 42);
        // A named group outside the list is refused, whatever exists on disk.
        for refused in ["wheel", "shadow", "sudo", "ibexwall-assistants2", ""] {
            assert!(resolve_group(refused).is_err(), "{refused}");
        }
    }

    use super::*;

    #[test]
    fn a_rollback_attempts_every_inverse_and_reports_what_failed() {
        let (root, sys) = sandbox("all-inverses");
        std::fs::create_dir_all(root.join("etc/ibexwall")).unwrap();
        use std::os::unix::fs::MetadataExt as _;
        let me = std::fs::metadata(&root).unwrap();
        let (uid, gid) = (me.uid(), me.gid());
        let snap = root.join("snapshots/tx1");
        std::fs::create_dir_all(snap.join("files")).unwrap();
        let write_blob = |name: &str, content: &[u8]| {
            std::fs::write(snap.join("files").join(name), content).unwrap();
            PriorFile {
                blob: name.into(),
                mode: 0o644,
                uid,
                gid,
                sha256: hex::encode(Sha256::digest(content)),
            }
        };
        let manifest = SnapshotManifest {
            tx: "tx1".into(),
            entries: vec![
                SnapshotEntry::File {
                    op_index: 0,
                    path: "/etc/ibexwall/good.conf".into(),
                    prior: Some(write_blob("good.bin", b"good")),
                },
                SnapshotEntry::File {
                    op_index: 1,
                    path: "/etc/ibexwall/missing.conf".into(),
                    // The blob is absent, so restoring this entry fails.
                    prior: Some(PriorFile {
                        blob: "missing.bin".into(),
                        mode: 0o644,
                        uid,
                        gid,
                        sha256: hex::encode(Sha256::digest(b"never written")),
                    }),
                },
                SnapshotEntry::File {
                    op_index: 2,
                    path: "/etc/ibexwall/later.conf".into(),
                    prior: Some(write_blob("later.bin", b"later")),
                },
            ],
        };
        let error = apply_snapshot_inverses(&sys, &root.join("snapshots"), &manifest).unwrap_err();
        assert!(
            format!("{error:#}").contains("missing.conf"),
            "the failure must be reported"
        );
        // Entries on both sides of the failure still ran.
        assert_eq!(
            std::fs::read(root.join("etc/ibexwall/good.conf")).unwrap(),
            b"good"
        );
        assert_eq!(
            std::fs::read(root.join("etc/ibexwall/later.conf")).unwrap(),
            b"later"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_ufw_rollback_follows_the_restored_configuration() {
        use std::sync::Arc;
        let fs = Arc::new(crate::FakeFs::new());
        let runner = Arc::new(crate::firewall::FakeRunner::new());
        let sys = crate::SysBundle {
            fs: fs.clone(),
            runner: runner.clone(),
            systemd: Arc::new(crate::FakeSystemd::new()),
            sysctl: Arc::new(crate::FakeSysctl::new()),
            clock: Arc::new(crate::FakeClock::new(1_793_534_400)),
            nft: Arc::new(crate::FakeNft::new()),
            allow_system_executors: false,
            use_transient_executor: false,
            executor_work_dir: None,
        };
        let manifest = SnapshotManifest {
            tx: "tx1".into(),
            entries: vec![SnapshotEntry::Firewall {
                op_index: 0,
                backend: "ufw".into(),
            }],
        };
        // It was off before the transaction turned it on: turn it off.
        fs.seed(Path::new("/etc/ufw/ufw.conf"), b"ENABLED=no\n");
        apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &manifest).unwrap();
        // It was on: re-read the rules, then turn it on (a reload alone
        // would not, after a disable).
        fs.seed(Path::new("/etc/ufw/ufw.conf"), b"ENABLED=yes\n");
        apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &manifest).unwrap();
        assert_eq!(
            runner.calls(),
            vec![
                vec!["/usr/sbin/ufw".to_string(), "disable".into()],
                vec!["/usr/sbin/ufw".to_string(), "reload".into()],
                vec![
                    "/usr/sbin/ufw".to_string(),
                    "--force".into(),
                    "enable".into()
                ],
            ]
        );
    }

    #[test]
    fn a_stopped_firewalld_is_not_asked_to_reload() {
        use std::sync::Arc;
        let runner = Arc::new(crate::firewall::FakeRunner::new());
        let sys = crate::SysBundle {
            fs: Arc::new(crate::FakeFs::new()),
            runner: runner.clone(),
            systemd: Arc::new(crate::FakeSystemd::new()),
            sysctl: Arc::new(crate::FakeSysctl::new()),
            clock: Arc::new(crate::FakeClock::new(1_793_534_400)),
            nft: Arc::new(crate::FakeNft::new()),
            allow_system_executors: false,
            use_transient_executor: false,
            executor_work_dir: None,
        };
        let manifest = SnapshotManifest {
            tx: "tx1".into(),
            entries: vec![SnapshotEntry::Firewall {
                op_index: 1,
                backend: "firewalld".into(),
            }],
        };
        // A firewalld that was already running is told to reload.
        apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &manifest).unwrap();
        assert_eq!(
            runner.calls(),
            vec![vec!["/usr/bin/firewall-cmd".to_string(), "--reload".into()]]
        );
        // One the transaction started is stopped by the rollback instead.
        let started = SnapshotManifest {
            tx: "tx2".into(),
            entries: vec![
                SnapshotEntry::Unit {
                    op_index: 0,
                    unit: "firewalld.service".into(),
                    enabled: serde_json::to_string(&crate::Enabled::Disabled).unwrap(),
                    active: false,
                    restarted: false,
                },
                SnapshotEntry::Firewall {
                    op_index: 1,
                    backend: "firewalld".into(),
                },
            ],
        };
        apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &started).unwrap();
        assert_eq!(runner.calls().len(), 1, "{:?}", runner.calls());
    }

    fn fake_sys() -> (crate::SysBundle, std::sync::Arc<crate::FakeSystemd>) {
        use std::sync::Arc;
        let systemd = Arc::new(crate::FakeSystemd::new());
        let sys = crate::SysBundle {
            fs: Arc::new(crate::FakeFs::new()),
            runner: Arc::new(crate::firewall::FakeRunner::new()),
            systemd: systemd.clone(),
            sysctl: Arc::new(crate::FakeSysctl::new()),
            clock: Arc::new(crate::FakeClock::new(1_793_534_400)),
            nft: Arc::new(crate::FakeNft::new()),
            allow_system_executors: false,
            use_transient_executor: false,
            executor_work_dir: None,
        };
        (sys, systemd)
    }

    /// The resolver was running and restarted by the change it undoes.
    fn restarted(unit: &str) -> SnapshotManifest {
        SnapshotManifest {
            tx: "tx1".into(),
            entries: vec![SnapshotEntry::Unit {
                op_index: 0,
                unit: unit.into(),
                enabled: serde_json::to_string(&crate::Enabled::Enabled).unwrap(),
                active: true,
                restarted: true,
            }],
        }
    }

    #[test]
    fn a_rollback_clears_the_start_limit_before_it_restarts() {
        let (sys, systemd) = fake_sys();
        let manifest = restarted("ibexwall-dns.service");
        apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &manifest).unwrap();
        let log = systemd.log.snapshot();
        let reset = log
            .iter()
            .position(|l| l == "reset-failed ibexwall-dns.service");
        let restart = log
            .iter()
            .position(|l| l.starts_with("Restart ibexwall-dns.service"));
        assert!(
            reset.is_some() && restart.is_some() && reset < restart,
            "{log:?}"
        );
    }

    #[test]
    fn an_uninstall_leaves_ibexwall_units_alone_and_restores_the_others() {
        let (sys, systemd) = fake_sys();
        let mut manifest = restarted("ibexwall-dns.service");
        manifest
            .entries
            .extend(restarted("systemd-resolved.service").entries);
        apply_snapshot_inverses_for(
            &sys,
            Path::new("/nonexistent"),
            &manifest,
            RollbackFor::Uninstall,
        )
        .unwrap();
        let log = systemd.log.snapshot();
        assert!(!log.iter().any(|l| l.contains("ibexwall-dns")), "{log:?}");
        assert!(
            log.iter()
                .any(|l| l.starts_with("Restart systemd-resolved.service")),
            "{log:?}"
        );
    }

    #[test]
    fn a_rollback_puts_a_symlink_back_as_a_symlink() {
        use crate::fs::Fs as _;
        use std::path::PathBuf;
        let fs = std::sync::Arc::new(crate::FakeFs::new());
        let (mut sys, _) = fake_sys();
        sys.fs = fs.clone();
        fs.symlink(Path::new("/etc/resolv.conf"), Path::new("/run/stub.conf"));
        // The forward write replaced the link with a regular file.
        fs.write_atomic(Path::new("/etc/resolv.conf"), b"x", 0o644, None)
            .unwrap();
        assert_eq!(fs.read_link(Path::new("/etc/resolv.conf")).unwrap(), None);
        let manifest = SnapshotManifest {
            tx: "tx1".into(),
            entries: vec![SnapshotEntry::Symlink {
                op_index: 0,
                path: "/etc/resolv.conf".into(),
                target: "/run/stub.conf".into(),
            }],
        };
        apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &manifest).unwrap();
        assert_eq!(
            fs.read_link(Path::new("/etc/resolv.conf")).unwrap(),
            Some(PathBuf::from("/run/stub.conf"))
        );
        assert!(!fs.exists(Path::new("/etc/resolv.conf")));
    }

    #[test]
    fn a_unit_that_did_not_exist_is_disabled_and_stopped_on_rollback() {
        let (sys, _) = fake_sys();
        // The transaction wrote a unit file, enabled it and started it.
        sys.systemd
            .apply("new.service", UnitAction::Enable, true)
            .unwrap();
        let manifest = SnapshotManifest {
            tx: "tx1".into(),
            entries: vec![SnapshotEntry::Unit {
                op_index: 1,
                unit: "new.service".into(),
                enabled: serde_json::to_string(&crate::Enabled::NotFound).unwrap(),
                active: false,
                restarted: false,
            }],
        };
        apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &manifest).unwrap();
        let state = sys.systemd.snapshot("new.service").unwrap();
        assert_eq!(state.enabled, crate::Enabled::Disabled);
        assert!(!state.active);
    }

    #[test]
    fn a_failed_ufw_enable_reports_the_reload_failure_too() {
        use std::sync::Arc;
        let fs = Arc::new(crate::FakeFs::new());
        let runner = Arc::new(crate::firewall::FakeRunner::new());
        let sys = crate::SysBundle {
            fs: fs.clone(),
            runner: runner.clone(),
            systemd: Arc::new(crate::FakeSystemd::new()),
            sysctl: Arc::new(crate::FakeSysctl::new()),
            clock: Arc::new(crate::FakeClock::new(1_793_534_400)),
            nft: Arc::new(crate::FakeNft::new()),
            allow_system_executors: false,
            use_transient_executor: false,
            executor_work_dir: None,
        };
        fs.seed(Path::new("/etc/ufw/ufw.conf"), b"ENABLED=yes\n");
        *runner.fail_on.lock().unwrap() = Some("ufw".into());
        let manifest = SnapshotManifest {
            tx: "tx1".into(),
            entries: vec![SnapshotEntry::Firewall {
                op_index: 0,
                backend: "ufw".into(),
            }],
        };
        let error = apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &manifest)
            .unwrap_err()
            .to_string();
        assert!(error.contains("turn ufw on again"), "{error}");
        assert!(error.contains("reload also failed"), "{error}");
    }

    #[test]
    fn a_unit_uninstalled_since_the_change_is_left_out_of_the_undo() {
        use std::sync::Arc;
        let systemd = Arc::new(crate::FakeSystemd::new());
        let sys = crate::SysBundle {
            fs: Arc::new(crate::FakeFs::new()),
            runner: Arc::new(crate::firewall::FakeRunner::new()),
            systemd: systemd.clone(),
            sysctl: Arc::new(crate::FakeSysctl::new()),
            clock: Arc::new(crate::FakeClock::new(1_793_534_400)),
            nft: Arc::new(crate::FakeNft::new()),
            allow_system_executors: false,
            use_transient_executor: false,
            executor_work_dir: None,
        };
        systemd.uninstall("gone.service");
        let manifest = SnapshotManifest {
            tx: "tx1".into(),
            entries: vec![SnapshotEntry::Unit {
                op_index: 0,
                unit: "gone.service".into(),
                enabled: serde_json::to_string(&crate::Enabled::Enabled).unwrap(),
                active: true,
                restarted: true,
            }],
        };
        apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &manifest).unwrap();
        assert_eq!(
            systemd.get("gone.service").enabled,
            crate::Enabled::NotFound
        );
    }

    #[test]
    fn a_masked_unit_is_unmasked_before_its_enablement_is_restored() {
        use std::sync::Arc;
        let sys = crate::SysBundle {
            fs: Arc::new(crate::FakeFs::new()),
            runner: Arc::new(crate::firewall::FakeRunner::new()),
            systemd: Arc::new(crate::FakeSystemd::new()),
            sysctl: Arc::new(crate::FakeSysctl::new()),
            clock: Arc::new(crate::FakeClock::new(1_793_534_400)),
            nft: Arc::new(crate::FakeNft::new()),
            allow_system_executors: false,
            use_transient_executor: false,
            executor_work_dir: None,
        };
        // The forward op masked a unit that was enabled before.
        sys.systemd
            .apply("svc.service", UnitAction::Mask, false)
            .unwrap();
        let manifest = SnapshotManifest {
            tx: "tx1".into(),
            entries: vec![SnapshotEntry::Unit {
                op_index: 0,
                unit: "svc.service".into(),
                enabled: serde_json::to_string(&crate::Enabled::Enabled).unwrap(),
                active: false,
                restarted: false,
            }],
        };
        apply_snapshot_inverses(&sys, Path::new("/nonexistent"), &manifest).unwrap();
        // Enable alone would have failed on a masked unit; the unmask
        // step must leave it enabled.
        assert_eq!(
            sys.systemd.snapshot("svc.service").unwrap().enabled,
            crate::Enabled::Enabled
        );
    }

    fn sandbox(name: &str) -> (std::path::PathBuf, crate::SysBundle) {
        let root = std::env::temp_dir().join(format!("ibexwall-ops-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let sys = crate::SysBundle::real_under(&root);
        (root, sys)
    }

    fn block(app_id: &str) -> Op {
        Op::FlatpakOverride {
            app_id: app_id.into(),
            args: vec!["--unshare=network".into()],
        }
    }

    #[test]
    fn flatpak_override_writes_the_known_file_and_merges_into_an_existing_one() {
        let (root, sys) = sandbox("flatpak");
        let dir = root.join("var/lib/flatpak/overrides");

        execute(&block("org.example.Fresh"), &sys).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("org.example.Fresh")).unwrap(),
            "[Context]\nshared=!network;\n"
        );

        std::fs::write(
            dir.join("org.example.Mine"),
            "[Context]\nshared=ipc;\nfilesystems=home;\n",
        )
        .unwrap();
        execute(&block("org.example.Mine"), &sys).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("org.example.Mine")).unwrap(),
            "[Context]\nshared=ipc;!network;\nfilesystems=home;\n"
        );

        // Doing it again changes nothing, not even the bytes.
        let before = std::fs::read(dir.join("org.example.Mine")).unwrap();
        execute(&block("org.example.Mine"), &sys).unwrap();
        assert_eq!(std::fs::read(dir.join("org.example.Mine")).unwrap(), before);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn flatpak_override_refuses_anything_but_the_one_change() {
        let (root, sys) = sandbox("flatpak-refuse");
        for op in [
            block("../../etc/passwd"),
            block("firefox"),
            Op::FlatpakOverride {
                app_id: "org.example.App".into(),
                args: vec!["--filesystem=host".into()],
            },
            Op::FlatpakOverride {
                app_id: "org.example.App".into(),
                args: vec![],
            },
        ] {
            assert!(execute(&op, &sys).is_err(), "{op:?}");
        }
        assert!(!root.join("var").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn write_directories_include_the_flatpak_overrides_directory() {
        assert_eq!(
            write_directories(&[block("org.example.App"), block("org.other.App")]),
            vec!["/var/lib/flatpak/overrides".to_string()]
        );
        // An invalid id contributes nothing.
        assert!(write_directories(&[block("nope")]).is_empty());
    }

    #[test]
    fn a_tls_pair_is_written_with_a_private_key_and_a_public_certificate() {
        use std::os::unix::fs::PermissionsExt;
        let (root, sys) = sandbox("tls");
        let op = Op::TlsKeyPair {
            cert_path: "/mcp/tls.crt".into(),
            key_path: "/mcp/tls.key".into(),
            hosts: vec!["mcp.example".into()],
            days: 30,
            key_group: "root".into(),
        };
        execute(&op, &sys).unwrap();
        let mode = |p: &str| {
            std::fs::metadata(root.join(p))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!((mode("mcp/tls.key"), mode("mcp/tls.crt")), (0o640, 0o644));
        let key = std::fs::read_to_string(root.join("mcp/tls.key")).unwrap();
        assert!(key.contains("PRIVATE KEY"));
        // Two runs make two different keys.
        execute(&op, &sys).unwrap();
        assert_ne!(
            key,
            std::fs::read_to_string(root.join("mcp/tls.key")).unwrap()
        );
        assert_eq!(write_directories(&[op]).len(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn write_directories_are_parent_dirs_deduped_and_sorted() {
        let ops = [
            Op::FileWrite {
                path: "/etc/sysctl.d/a.conf".into(),
                content: String::new(),
                mode: "0644".into(),
                owner: "root".into(),
                group: "root".into(),
            },
            Op::FileRemove {
                path: "/etc/sysctl.d/b.conf".into(),
            },
            Op::FileRemove {
                path: "/etc/NetworkManager/conf.d/c.conf".into(),
            },
            Op::SysctlSet {
                key: "k".into(),
                value: "1".into(),
            },
        ];
        assert_eq!(
            write_directories(&ops),
            vec![
                "/etc/NetworkManager/conf.d".to_string(),
                "/etc/sysctl.d".to_string()
            ]
        );
        let with_browser = [
            Op::BrowserPolicy {
                browser: "firefox".into(),
                policy: serde_json::json!({}),
            },
            Op::BrowserPolicy {
                browser: "brave".into(),
                policy: serde_json::json!({}),
            },
        ];
        assert_eq!(
            write_directories(&with_browser),
            vec![
                "/etc/brave/policies/managed".to_string(),
                "/etc/firefox/policies".to_string()
            ]
        );
    }
}
