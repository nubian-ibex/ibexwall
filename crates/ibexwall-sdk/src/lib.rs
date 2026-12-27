// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! IbexWall plugin SDK.
//!
//! A plugin implements [`Plugin`] and calls [`serve`]. The SDK owns the
//! wire protocol (`com.ibexwall.Plugin` over varlink), socket creation and
//! stale-socket cleanup, so a plugin only contains its own logic.
//! Plugins **propose** typed operations ([`ibexwall_proto::Op`]); the core
//! validates and executes them.
//!
//! This crate is permissively licensed and must not depend on GPL code.

pub mod detect;
pub mod scanner;

use std::future::Future;
use std::sync::Arc;

use ibexwall_proto::{CheckReport, Op, names};
use ibexwall_varlink::{Call, Handler, Reply, ServiceInfo, futures_handle::BoxHandle};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio::sync::mpsc::Sender;

pub use ibexwall_proto as proto;

/// Errors a plugin can report; they are mapped to named varlink errors.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    /// A caller-supplied value is wrong.
    #[error("invalid {field}: {reason}")]
    Invalid { field: String, reason: String },
    /// The plugin does not implement the method.
    #[error("method `{0}` is not supported by this plugin")]
    Unsupported(&'static str),
    /// Anything else; the message reaches the user, so keep it free of
    /// secrets.
    #[error("{0}")]
    Failed(String),
}

impl PluginError {
    pub fn invalid(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Invalid {
            field: field.into(),
            reason: reason.into(),
        }
    }

    fn into_reply(self) -> Reply {
        match self {
            Self::Invalid { field, reason } => Reply::error(
                "com.ibexwall.Core.InvalidArgument",
                json!({ "field": field, "reason": reason }),
            ),
            Self::Unsupported(method) => Reply::error(
                ibexwall_varlink::service_errors::METHOD_NOT_IMPLEMENTED,
                json!({ "method": method }),
            ),
            Self::Failed(reason) => {
                Reply::error("com.ibexwall.Plugin.Failed", json!({ "reason": reason }))
            }
        }
    }
}

/// The plugin contract. Only `id` and `check` are required.
pub trait Plugin: Send + Sync + 'static {
    /// Plugin id, `<category>.<name>`.
    fn id(&self) -> &'static str;

    /// Evaluates the plugin's checks. Must not change the system.
    fn check(&self, config: Value)
    -> impl Future<Output = Result<CheckReport, PluginError>> + Send;

    /// Proposes the operations for a configuration change.
    fn plan(&self, config: Value) -> impl Future<Output = Result<Vec<Op>, PluginError>> + Send {
        let _ = config;
        async { Err(PluginError::Unsupported("Plan")) }
    }

    /// Verifies the result after the core applied `ops`.
    fn verify(&self, transaction: &str, ops: &[Op]) -> impl Future<Output = bool> + Send {
        let _ = (transaction, ops);
        async { true }
    }
}

/// Serves on the socket systemd passed in (`LISTEN_FDS`), or else binds the
/// plugin socket under `IBEXWALL_ROOT` (removing a stale one left by a
/// killed predecessor), and serves until the process stops.
pub async fn serve<P: Plugin>(plugin: P) -> std::io::Result<()> {
    // Started by a systemd socket unit (the packaged layout): the socket is
    // already bound, owned and permissioned by systemd, so the plugin needs
    // no write access to /run and the core needs no right over the units.
    if let Some(std_listener) = listenfd::ListenFd::from_env().take_unix_listener(0)? {
        std_listener.set_nonblocking(true)?;
        return serve_on(UnixListener::from_std(std_listener)?, plugin).await;
    }
    let socket = names::plugin_socket(plugin.id());
    if let Some(parent) = socket.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(&socket);
    serve_on(UnixListener::bind(&socket)?, plugin).await
}

/// Serves on an already bound listener (tests, socket activation).
pub async fn serve_on<P: Plugin>(listener: UnixListener, plugin: P) -> std::io::Result<()> {
    let info = ServiceInfo {
        vendor: "Nubian Ibex".into(),
        product: plugin.id().into(),
        version: String::new(),
        url: String::new(),
        interfaces: Default::default(),
    };
    ibexwall_varlink::serve(listener, info, Arc::new(Adapter(Arc::new(plugin))))
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))
}

struct Adapter<P>(Arc<P>);

impl<P: Plugin> Handler for Adapter<P> {
    fn handle(&self, call: Call, out: Sender<Reply>) -> BoxHandle {
        let plugin = Arc::clone(&self.0);
        BoxHandle::new(async move {
            let method = call
                .method
                .strip_prefix("com.ibexwall.Plugin.")
                .unwrap_or(&call.method)
                .to_string();
            let reply = dispatch(&*plugin, &method, call.parameters).await;
            let _ = out.send(reply).await;
        })
    }
}

async fn dispatch<P: Plugin>(plugin: &P, method: &str, params: Value) -> Reply {
    match method {
        "Describe" => Reply::result(json!({ "manifest": { "id": plugin.id() }, "api": 1 })),
        "Check" => match plugin
            .check(params.get("config").cloned().unwrap_or(Value::Null))
            .await
        {
            Ok(report) => Reply::result(json!({
                "findings": report.findings,
                "results": report.results,
            })),
            Err(err) => err.into_reply(),
        },
        "Plan" => match plugin
            .plan(params.get("config").cloned().unwrap_or(Value::Null))
            .await
        {
            Ok(ops) => Reply::result(json!({ "ops": ops, "notes": [], "may_affect_keys": [] })),
            Err(err) => err.into_reply(),
        },
        "Verify" => {
            let tx = params
                .get("transaction_id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let ops: Vec<Op> = params
                .get("ops")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            Reply::result(json!({ "ok": plugin.verify(tx, &ops).await, "details": [] }))
        }
        "Monitor" | "Reconcile" => PluginError::Unsupported("Monitor/Reconcile").into_reply(),
        other => Reply::error(
            ibexwall_varlink::service_errors::METHOD_NOT_FOUND,
            json!({ "method": other }),
        ),
    }
}

/// Largest file [`Sandbox::read_bytes`] returns.
pub const MAX_READ_BYTES: u64 = 8 * 1024 * 1024;

/// Read-only view of a filesystem tree rooted at `root`.
///
/// Checks read through it instead of using absolute paths, so they run
/// against the real system (`/`), against `IBEXWALL_ROOT`, and against
/// fixture trees in tests with the same code.
#[derive(Debug, Clone)]
pub struct Sandbox {
    root: std::path::PathBuf,
}

impl Sandbox {
    /// The real system, or `IBEXWALL_ROOT` when it is set.
    pub fn system() -> Self {
        Self {
            root: names::root(),
        }
    }

    pub fn at(root: impl Into<std::path::PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, absolute: &str) -> std::path::PathBuf {
        names::path_under(&self.root, absolute)
    }

    /// File contents; `None` when missing or unreadable ("cannot tell",
    /// never a pass). Symlinks are followed (`/etc/os-release` is one), but
    /// only to a regular file of at most [`MAX_READ_BYTES`]: some of what is
    /// read lives in a home directory, where a link to `/dev/zero` or a FIFO
    /// would block the plugin or exhaust its memory. The open never waits.
    pub fn read(&self, path: &str) -> Option<String> {
        self.read_up_to(path, MAX_READ_BYTES)
    }

    /// [`Sandbox::read`] with a limit the caller sets, for a file its own
    /// tool wrote that is known to run past the default (an OpenSCAP report
    /// is 15 MB). The same checks apply: a regular file, never waited on.
    pub fn read_up_to(&self, path: &str, limit: u64) -> Option<String> {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(self.path(path))
            .ok()?;
        // /proc files report a size of 0, so the size is not trusted: the
        // read itself is capped.
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > limit {
            return None;
        }
        String::from_utf8(bytes).ok()
    }

    /// Raw file contents (EFI variables are binary). Only a regular file of
    /// at most [`MAX_READ_BYTES`]: a user-owned `~/.bashrc` can be a link to
    /// `/dev/zero` or a FIFO, which would block or exhaust memory. The open
    /// refuses a final symlink and never waits on a FIFO.
    pub fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits() as i32)
            .open(self.path(path))
            .ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > MAX_READ_BYTES {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(MAX_READ_BYTES + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= MAX_READ_BYTES).then_some(bytes)
    }

    pub fn exists(&self, path: &str) -> bool {
        self.path(path).exists()
    }

    /// Where a configuration file is on this machine: `/etc/x` when it is
    /// there, else the distribution's own under `/usr/etc/x`, else `/etc/x`.
    /// openSUSE Leap 16 ships its defaults under `/usr/etc` and creates the
    /// `/etc` file only when somebody edits it.
    pub fn config_path(&self, etc_path: &str) -> String {
        if !self.exists(etc_path)
            && let Some(rest) = etc_path.strip_prefix("/etc/")
        {
            let vendor = format!("/usr/etc/{rest}");
            if self.exists(&vendor) {
                return vendor;
            }
        }
        etc_path.to_string()
    }

    /// Whether a regular file holds `needle`, however large it is: it is read
    /// in blocks and never kept, for what `read` refuses (the SCAP data
    /// streams run to tens of MB). Unreadable, a FIFO or missing is `false`.
    /// shortcut: no size cap, only root-owned system paths are named here.
    pub fn file_contains(&self, path: &str, needle: &str) -> bool {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let needle = needle.as_bytes();
        let Ok(mut file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(self.path(path))
        else {
            return false;
        };
        if needle.is_empty() || !file.metadata().is_ok_and(|meta| meta.is_file()) {
            return false;
        }
        let mut buf = vec![0u8; 64 * 1024 + needle.len()];
        // The tail of one block is kept in front of the next, so a match
        // that straddles two blocks is found.
        let mut kept = 0;
        loop {
            let Ok(read @ 1..) = file.read(&mut buf[kept..]) else {
                return false;
            };
            let end = kept + read;
            if buf[..end].windows(needle.len()).any(|w| w == needle) {
                return true;
            }
            kept = (needle.len() - 1).min(end);
            buf.copy_within(end - kept..end, 0);
        }
    }

    /// Whether the path is there at all, a link included even when its
    /// target is not a file: systemd's `/run/systemd/units/invocation:<unit>`
    /// entries are links to an id, not to anything on disk.
    pub fn has_entry(&self, path: &str) -> bool {
        std::fs::symlink_metadata(self.path(path)).is_ok()
    }

    /// Target of a symlink (not followed), as text.
    pub fn read_link(&self, path: &str) -> Option<String> {
        std::fs::read_link(self.path(path))
            .ok()
            .map(|t| t.to_string_lossy().into_owned())
    }

    /// Sorted names of the entries of a directory (empty when unreadable).
    pub fn list(&self, dir: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.path(dir))
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    /// True when the directory exists but cannot be listed.
    pub fn is_unreadable_dir(&self, dir: &str) -> bool {
        let path = self.path(dir);
        path.is_dir() && std::fs::read_dir(path).is_err()
    }

    /// The host's mount table in `/proc/mounts` layout (`source point type
    /// options 0 0`), taken from PID 1's mount namespace. A plugin's own
    /// `/proc/self/mounts` is distorted by its sandbox (private `/tmp` and
    /// `/dev`, `ProtectHome` tmpfs, read-only remounts), so judging the
    /// host's mount options from it gives wrong verdicts. `None` when PID 1's
    /// table cannot be read: callers must say "cannot tell", not guess.
    pub fn host_mounts(&self) -> Option<String> {
        let text = self.read("/proc/1/mountinfo")?;
        let mut out = String::new();
        for line in text.lines() {
            // id parent maj:min root point options [optional...] - type source super
            let (head, tail) = line.split_once(" - ")?;
            let head: Vec<&str> = head.split_whitespace().collect();
            let tail: Vec<&str> = tail.split_whitespace().collect();
            if head.len() < 6 || tail.len() < 2 {
                return None;
            }
            out.push_str(&format!(
                "{} {} {} {} 0 0\n",
                tail[1], head[4], tail[0], head[5]
            ));
        }
        Some(out)
    }

    /// Mode (low 12 bits), uid and gid of a file; `None` when it cannot
    /// be read ("cannot tell", never a pass).
    pub fn metadata(&self, path: &str) -> Option<(u32, u32, u32)> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(self.path(path)).ok()?;
        Some((meta.mode() & 0o7777, meta.uid(), meta.gid()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ibexwall_proto::{CheckOutcome, CheckResult, Severity};
    use ibexwall_varlink::Client;

    struct Probe;

    impl Plugin for Probe {
        fn id(&self) -> &'static str {
            "dev.probe"
        }

        async fn check(&self, config: Value) -> Result<CheckReport, PluginError> {
            if config.get("boom").is_some() {
                return Err(PluginError::Failed("boom".into()));
            }
            Ok(CheckReport {
                results: vec![CheckResult {
                    id: "probe.one".into(),
                    severity: Severity::Low,
                    outcome: CheckOutcome::Pass,
                }],
                findings: vec![],
            })
        }

        async fn plan(&self, config: Value) -> Result<Vec<Op>, PluginError> {
            match config.get("path").and_then(Value::as_str) {
                Some(path) => Ok(vec![Op::FileRemove { path: path.into() }]),
                None => Err(PluginError::invalid("path", "required")),
            }
        }
    }

    async fn client() -> (Client, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("ibx-sdk-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        tokio::spawn(serve_on(listener, Probe));
        (Client::connect(&path).await.unwrap(), path)
    }

    #[tokio::test]
    async fn serves_describe_check_plan_verify() {
        let (mut client, path) = client().await;
        let described = client
            .call("com.ibexwall.Plugin.Describe", json!({}))
            .await
            .unwrap();
        assert_eq!(described["manifest"]["id"], "dev.probe");

        let checked = client
            .call("com.ibexwall.Plugin.Check", json!({ "config": {} }))
            .await
            .unwrap();
        assert_eq!(checked["results"][0]["outcome"], "pass");

        let planned = client
            .call(
                "com.ibexwall.Plugin.Plan",
                json!({ "config": { "path": "/etc/x" } }),
            )
            .await
            .unwrap();
        assert_eq!(planned["ops"][0]["op"], "file.remove");

        let verified = client
            .call(
                "com.ibexwall.Plugin.Verify",
                json!({ "transaction_id": "t", "ops": [] }),
            )
            .await
            .unwrap();
        assert_eq!(verified["ok"], true);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn maps_plugin_errors_to_named_varlink_errors() {
        let (mut client, path) = client().await;
        let err = client
            .call("com.ibexwall.Plugin.Plan", json!({ "config": {} }))
            .await
            .unwrap_err();
        assert_eq!(err.name, "com.ibexwall.Core.InvalidArgument");
        let err = client
            .call(
                "com.ibexwall.Plugin.Check",
                json!({ "config": { "boom": 1 } }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.name, "com.ibexwall.Plugin.Failed");
        let err = client
            .call("com.ibexwall.Plugin.Monitor", json!({}))
            .await
            .unwrap_err();
        assert_eq!(
            err.name,
            ibexwall_varlink::service_errors::METHOD_NOT_IMPLEMENTED
        );
        let err = client
            .call("com.ibexwall.Plugin.Nope", json!({}))
            .await
            .unwrap_err();
        assert_eq!(err.name, ibexwall_varlink::service_errors::METHOD_NOT_FOUND);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn host_mounts_come_from_pid_one_in_proc_mounts_layout() {
        let root = std::env::temp_dir().join(format!("ibx-mnt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("proc/1")).unwrap();
        std::fs::write(
            root.join("proc/1/mountinfo"),
            "25 1 0:22 / /tmp rw,nosuid,nodev shared:5 - tmpfs tmpfs rw,size=1k\n\
             30 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
        )
        .unwrap();
        let sandbox = Sandbox::at(&root);
        assert_eq!(
            sandbox.host_mounts().as_deref(),
            Some("tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n/dev/sda1 / ext4 rw,relatime 0 0\n")
        );
        std::fs::remove_file(root.join("proc/1/mountinfo")).unwrap();
        assert_eq!(sandbox.host_mounts(), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn file_contains_finds_a_needle_past_the_read_limit_and_across_blocks() {
        let root = std::env::temp_dir().join(format!("ibx-fc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("h")).unwrap();
        let mut big = vec![b'.'; MAX_READ_BYTES as usize + 1];
        big.extend_from_slice(b"needle");
        std::fs::write(root.join("h/big"), &big).unwrap();
        // Split by the 64 KiB block: the needle starts three bytes before it.
        let mut split = vec![b'.'; 64 * 1024 - 3];
        split.extend_from_slice(b"needle");
        std::fs::write(root.join("h/split"), &split).unwrap();
        std::os::unix::fs::symlink("/dev/zero", root.join("h/zero")).unwrap();
        let sandbox = Sandbox::at(&root);
        assert!(sandbox.read("/h/big").is_none(), "read refuses it");
        assert!(sandbox.read_up_to("/h/big", MAX_READ_BYTES + 100).is_some());
        assert!(sandbox.read_up_to("/h/big", 10).is_none());
        assert!(sandbox.file_contains("/h/big", "needle"));
        assert!(sandbox.file_contains("/h/split", "needle"));
        assert!(!sandbox.file_contains("/h/big", "absent"));
        assert!(!sandbox.file_contains("/h/missing", "needle"));
        assert!(!sandbox.file_contains("/h/big", ""));
        assert!(
            !sandbox.file_contains("/h/zero", "needle"),
            "a device is not a file"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn read_bytes_takes_only_small_regular_files() {
        let root = std::env::temp_dir().join(format!("ibx-rb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("h")).unwrap();
        std::fs::write(root.join("h/ok"), "x").unwrap();
        std::fs::write(root.join("h/big"), vec![0u8; MAX_READ_BYTES as usize + 1]).unwrap();
        std::os::unix::fs::symlink("/dev/zero", root.join("h/zero")).unwrap();
        std::os::unix::fs::symlink("ok", root.join("h/link")).unwrap();
        let fifo = root.join("h/fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let sandbox = Sandbox::at(&root);
        assert_eq!(sandbox.read_bytes("/h/ok"), Some(b"x".to_vec()));
        for bad in ["/h/big", "/h/zero", "/h/link", "/h/fifo", "/h/none"] {
            assert_eq!(sandbox.read_bytes(bad), None, "{bad}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn read_follows_a_link_to_a_file_but_not_to_a_device_or_a_fifo() {
        let root = std::env::temp_dir().join(format!("ibx-rd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("h")).unwrap();
        std::fs::write(root.join("h/ok"), "text").unwrap();
        std::fs::write(root.join("h/big"), vec![b'a'; MAX_READ_BYTES as usize + 1]).unwrap();
        std::fs::write(root.join("h/binary"), [0xff, 0xfe]).unwrap();
        std::os::unix::fs::symlink("/dev/zero", root.join("h/zero")).unwrap();
        std::os::unix::fs::symlink("ok", root.join("h/link")).unwrap();
        let fifo = root.join("h/fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let sandbox = Sandbox::at(&root);
        // os-release is a link on most distributions: it must still read.
        assert_eq!(sandbox.read("/h/link").as_deref(), Some("text"));
        for bad in ["/h/big", "/h/zero", "/h/fifo", "/h/binary", "/h/none"] {
            assert_eq!(sandbox.read(bad), None, "{bad}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sandbox_reads_lists_and_reports_missing_files() {
        let root = std::env::temp_dir().join(format!("ibx-sbx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc/d")).unwrap();
        std::fs::write(root.join("etc/d/b"), "B").unwrap();
        std::fs::write(root.join("etc/d/a"), "A").unwrap();
        let sandbox = Sandbox::at(&root);
        assert_eq!(sandbox.read("/etc/d/a").as_deref(), Some("A"));
        assert_eq!(sandbox.read("/etc/d/none"), None);
        assert!(sandbox.exists("/etc/d"));
        assert_eq!(sandbox.list("/etc/d"), vec!["a", "b"]);
        assert!(sandbox.list("/etc/nope").is_empty());
        assert!(!sandbox.is_unreadable_dir("/etc/d"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_config_file_missing_from_etc_is_looked_for_in_usr_etc() {
        // openSUSE Leap 16 ships the distribution's file under /usr/etc and
        // makes the /etc one only when somebody edits it.
        let root = std::env::temp_dir().join(format!("ibx-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("usr/etc")).unwrap();
        std::fs::write(root.join("usr/etc/vendor.conf"), "V").unwrap();
        std::fs::write(root.join("usr/etc/both.conf"), "V").unwrap();
        std::fs::write(root.join("etc/both.conf"), "E").unwrap();
        let sandbox = Sandbox::at(&root);
        assert_eq!(
            sandbox.config_path("/etc/vendor.conf"),
            "/usr/etc/vendor.conf"
        );
        // The person's own file wins, and so does a path nobody ships.
        assert_eq!(sandbox.config_path("/etc/both.conf"), "/etc/both.conf");
        assert_eq!(sandbox.config_path("/etc/none.conf"), "/etc/none.conf");
        // Only /etc is searched for a twin.
        assert_eq!(sandbox.config_path("/var/x"), "/var/x");
        let _ = std::fs::remove_dir_all(&root);
    }
}
