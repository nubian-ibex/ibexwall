// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! The connection monitor, core side. The eBPF loader runs as a privileged
//! child process (its own boundary: aya and CAP_BPF stay out of the core)
//! and prints one JSON object per connection; this module reads them,
//! correlates the destination with the resolver's answers, rolls them up
//! and raises events. Monitor only: nothing here blocks traffic.
//!
//! Every field of a line is untrusted data (process names, paths, cgroup
//! text): it is parsed and stored, never interpolated into anything.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};

use ibexwall_apps::{Alert, Correlator, Observation, normalize_domain};
use ibexwall_identity::{AppKind, Identity};
use ibexwall_proto::{AppDestination, AppEntry, Event, MonitorStatus, Severity, TrafficPoint};
use ibexwall_sys::{Clock, format_rfc3339};

use crate::Core;

/// One line from the loader.
#[derive(Debug, Deserialize)]
struct Line {
    #[serde(default)]
    exe: Option<String>,
    #[serde(default)]
    exe_hash: Option<String>,
    #[serde(default)]
    package: Option<String>,
    dst: String,
    port: u16,
    kind: AppKind,
    #[serde(default)]
    id: String,
    /// The socket's counter key, when the kernel gave one.
    #[serde(default)]
    cookie: Option<u64>,
}

/// The bytes each socket moved since the last line: `[cookie, sent,
/// received]` (ADR-0053).
#[derive(Debug, Deserialize)]
struct TrafficLine {
    traffic: Vec<(u64, u64, u64)>,
}

/// Which program owns each socket the loader counts. Filled by the
/// connection lines, read by the traffic lines that follow seconds later.
#[derive(Default)]
struct Cookies {
    owners: std::collections::HashMap<u64, (String, i64)>,
    /// Bytes of a socket whose connection line has not arrived yet: the
    /// loader enriches connections on a queue that can fall behind (a
    /// package query, a large file to hash), while counters go straight out.
    parked: std::collections::HashMap<u64, Parked>,
}

/// `(sent, received, when it was parked)`.
type Parked = (u64, u64, i64);

/// How long bytes wait for their socket to be named, and how many sockets
/// may wait at once.
const PARK_SECONDS: i64 = 60;
const PARK_MAX: usize = 4096;

/// Sockets remembered at once. Past it, the ones idle for an hour go, then
/// everything: a socket forgotten early only loses the bytes it moves later.
const COOKIES_MAX: usize = 131_072;

impl Cookies {
    fn learn(&mut self, cookie: u64, app: String, now: i64) {
        if self.owners.len() >= COOKIES_MAX && !self.owners.contains_key(&cookie) {
            self.owners.retain(|_, (_, used)| now - *used < 3600);
            if self.owners.len() >= COOKIES_MAX {
                self.owners.clear();
            }
        }
        self.owners.insert(cookie, (app, now));
    }

    fn park(&mut self, cookie: u64, sent: u64, received: u64, now: i64) {
        if self.parked.len() >= PARK_MAX && !self.parked.contains_key(&cookie) {
            self.parked.retain(|_, (_, _, at)| now - *at < PARK_SECONDS);
            if self.parked.len() >= PARK_MAX {
                return;
            }
        }
        let entry = self.parked.entry(cookie).or_insert((0, 0, now));
        entry.0 = entry.0.saturating_add(sent);
        entry.1 = entry.1.saturating_add(received);
    }

    /// The parked bytes whose socket has been named since, as `(app, sent,
    /// received)`; what has waited too long is dropped.
    fn take_named(&mut self, now: i64) -> Vec<(String, u64, u64)> {
        let owners = &self.owners;
        let mut named = Vec::new();
        self.parked.retain(|cookie, (sent, received, at)| {
            if let Some((app, _)) = owners.get(cookie) {
                named.push((app.clone(), *sent, *received));
                return false;
            }
            now - *at < PARK_SECONDS
        });
        named
    }

    fn owner(&mut self, cookie: u64, now: i64) -> Option<&str> {
        let (app, used) = self.owners.get_mut(&cookie)?;
        *used = now;
        Some(app)
    }
}

/// A status line from the loader instead of a connection.
#[derive(Debug, Deserialize)]
struct Meta {
    meta: String,
    #[serde(default)]
    reason: String,
}

const ASK_CHAIN: &str = "apps_ask";
const REFUSE_CHAIN: &str = "apps_ask_refuse";

/// How often the package-manager database mtime is re-read.
const DB_MTIME_TTL: i64 = 5;

pub struct Monitor {
    correlator: Mutex<Correlator>,
    status: Mutex<MonitorStatus>,
    package_db: Mutex<(i64, Option<i64>)>,
    cookies: Mutex<Cookies>,
    /// When the traffic tables were last trimmed.
    traffic_pruned: std::sync::atomic::AtomicI64,
    root: PathBuf,
    /// The policy line the monitor unit should be enforcing; every
    /// connection of the unit gets the current one, then each change.
    policy: tokio::sync::watch::Sender<String>,
    /// Lines for the unit that are events, not state: answers to Ask.
    outbound: tokio::sync::broadcast::Sender<String>,
    pub(crate) asks: crate::ask::Asks,
}

impl Monitor {
    pub fn new(root: PathBuf) -> Self {
        Self {
            correlator: Mutex::new(Correlator::default()),
            status: Mutex::new(MonitorStatus {
                running: false,
                reason: Some("not started".into()),
            }),
            package_db: Mutex::new((0, None)),
            cookies: Mutex::new(Cookies::default()),
            traffic_pruned: std::sync::atomic::AtomicI64::new(0),
            root,
            policy: tokio::sync::watch::channel(String::new()).0,
            outbound: tokio::sync::broadcast::channel(256).0,
            asks: crate::ask::Asks::default(),
        }
    }

    /// Sends a line to the monitor unit, if one is connected.
    pub(crate) fn send_to_unit(&self, line: String) {
        let _ = self.outbound.send(line);
    }

    /// The policy line the monitor unit is enforcing now: tests read it,
    /// the unit gets it on the watch channel.
    pub fn policy_line(&self) -> String {
        self.policy.borrow().clone()
    }

    /// The domain the resolver last answered with this address.
    pub(crate) fn lookup_domain(&self, ip: IpAddr, now: i64) -> Option<String> {
        self.correlator
            .lock()
            .expect("lock poisoned")
            .lookup(ip, now.max(0) as u64)
            .map(str::to_string)
    }

    /// Rebuilds the policy from the stored modes and pushes it.
    pub fn refresh_policy(&self, core: &Core) -> Result<()> {
        let policy = core.state.with_conn(|conn| {
            let apps = ibexwall_apps::list_apps(conn)?;
            let modes = ibexwall_apps::policy::modes(conn)?;
            let default = ibexwall_apps::policy::default_mode(conn)?;
            let (timeout, fallback) = ibexwall_apps::policy::ask_settings(conn)?;
            let (mut policy, skipped) = ibexwall_apps::policy::build_report(
                &apps,
                &modes,
                default,
                &std::collections::HashMap::new(),
            );
            if !skipped.is_empty() {
                // The kernel cannot hold these rules; the rest still apply.
                eprintln!(
                    "ibexwall: {} program rule(s) not enforced (path too long or rule table full): {}",
                    skipped.len(),
                    skipped.join(", ")
                );
            }
            policy.ask_timeout_secs = timeout;
            policy.ask_fallback = fallback;
            Ok::<_, ibexwall_apps::store::Error>(policy)
        })?;
        let wants_ask = policy.default == "ask" || policy.rules.iter().any(|r| r.verdict == "ask");
        let line = serde_json::to_string(&serde_json::json!({ "policy": policy }))?;
        // The unit's every connection already carries the line; a new app
        // that changes nothing must not push another one (the tests read
        // one line per push, and the unit has nothing to do with it).
        if self.policy.borrow().as_str() != line {
            self.policy.send_replace(line);
        }
        self.reconcile_ask_chains(core, wants_ask);
        Ok(())
    }

    /// Installs the chains that hold an Ask connection's first packet while
    /// any app is in Ask mode, and removes them when none is (ADR-0036).
    /// Derived state, own table only: the queue rule carries `bypass`, so
    /// with no listener the packet is accepted.
    fn reconcile_ask_chains(&self, core: &Core, wanted: bool) {
        use ibexwall_sys::nft::Fragment;
        let engine = &core.engine;
        if !engine.sys.allow_system_executors {
            return;
        }
        let nft = &engine.sys.nft;
        let present = nft.capture(ASK_CHAIN).ok().flatten().is_some();
        let result = if wanted {
            let fragment: Fragment = serde_json::from_value(serde_json::json!({ "chains": [
                { "name": ASK_CHAIN, "priority": 5, "rules": [{
                    "ct_new": true,
                    "mark": { "mask": ibexwall_net_common::ASK_MARK_MASK,
                              "value": ibexwall_net_common::ASK_MARK_VALUE },
                    "verdict": { "queue": { "num": ibexwall_net_common::ASK_QUEUE } },
                }]},
                // A queue verdict resumes at the next hook entry, so the
                // refusal lives in a chain that runs after the queue.
                { "name": REFUSE_CHAIN, "priority": 6, "rules": [{
                    "mark": { "mask": ibexwall_net_common::ASK_MARK_MASK,
                              "value": ibexwall_net_common::REFUSED_MARK_VALUE },
                    "verdict": "reject",
                }]},
            ]}))
            .expect("the Ask fragment is well formed");
            nft.apply(&fragment)
        } else if present {
            nft.restore(ASK_CHAIN, None)
                .and_then(|()| nft.restore(REFUSE_CHAIN, None))
        } else {
            return;
        };
        match result {
            Ok(()) => core.persist_nft(),
            Err(error) => tracing::error!(%error, "reconciling the Ask chains failed"),
        }
    }

    pub fn status(&self) -> MonitorStatus {
        self.status.lock().expect("lock poisoned").clone()
    }

    pub fn set_status(&self, running: bool, reason: Option<&str>) {
        *self.status.lock().expect("lock poisoned") = MonitorStatus {
            running,
            reason: reason.map(str::to_string),
        };
    }

    /// The resolver's answer for `ip`, to be joined with later connections.
    pub fn learn(&self, ip: IpAddr, domain: &str, ttl: u32, now: i64) {
        self.correlator
            .lock()
            .expect("lock poisoned")
            .learn(ip, domain, ttl, now.max(0) as u64);
    }

    /// When the package manager's state last changed, cached briefly.
    fn package_db_changed(&self, now: i64) -> Option<i64> {
        let mut cache = self.package_db.lock().expect("lock poisoned");
        if now - cache.0 >= DB_MTIME_TTL {
            *cache = (now, newest_mtime(&self.root));
        }
        cache.1
    }

    /// Handles one loader line. Lines that are not connections the user
    /// cares about (loopback, unspecified) or not valid are skipped; a
    /// storage failure is returned.
    pub fn ingest_line(&self, core: &Core, line: &str, now: i64) -> Result<()> {
        self.ingest_batch(core, &[line], now)
    }

    /// Several lines at once. Connections are recorded in one transaction:
    /// at thousands a second, a commit per connection is the bottleneck.
    /// Questions and status lines are handled as they come.
    pub fn ingest_batch<S: AsRef<str>>(&self, core: &Core, lines: &[S], now: i64) -> Result<()> {
        let mut observations = Vec::with_capacity(lines.len());
        let mut moved: Vec<(u64, u64, u64)> = Vec::new();
        for line in lines {
            let line = line.as_ref();
            if line.starts_with(r#"{"traffic""#) {
                if let Ok(parsed) = serde_json::from_str::<TrafficLine>(line) {
                    moved.extend(parsed.traffic);
                }
            } else if let Ok(envelope) = serde_json::from_str::<crate::ask::AskEnvelope>(line) {
                if let Err(error) = self.handle_ask(core, envelope.ask, now) {
                    tracing::error!(%error, "handling an Ask request failed");
                }
            } else if let Ok(meta) = serde_json::from_str::<Meta>(line) {
                // The loader runs, with a limitation worth showing.
                // An empty reason says the limitation is over.
                if meta.meta == "degraded" {
                    self.set_status(true, Some(meta.reason.as_str()).filter(|r| !r.is_empty()));
                }
            } else if let Some(observation) = self.observation_from(line, now) {
                observations.push(observation);
            }
        }
        if observations.is_empty() {
            return self.record_traffic(core, &moved, now);
        }
        let recorded = core.state.with_conn(|conn| {
            let transaction = conn.unchecked_transaction()?;
            let mut all = Vec::new();
            for observation in &observations {
                for alert in ibexwall_apps::record(&transaction, observation)? {
                    all.push((observation, alert));
                }
            }
            transaction.commit()?;
            Ok::<_, anyhow::Error>(all)
        })?;
        // A first connection can make a stored mode active: the policy was
        // built before the app was ever seen, so its rule was not there.
        let first_connection = recorded
            .iter()
            .any(|(_, alert)| matches!(alert, ibexwall_apps::Alert::FirstConnection { .. }));
        for (observation, alert) in recorded {
            self.raise(core, observation, alert, now);
        }
        if first_connection && let Err(error) = self.refresh_policy(core) {
            tracing::error!(%error, "rebuilding the app policy failed");
        }
        // After the connections, so an app first seen in this batch exists.
        self.record_traffic(core, &moved, now)
    }

    /// Adds what the loader counted to the programs that own the sockets.
    /// A socket nobody has named yet waits a minute for its connection line.
    fn record_traffic(&self, core: &Core, moved: &[(u64, u64, u64)], now: i64) -> Result<()> {
        let mut per_app: std::collections::HashMap<String, (u64, u64)> = Default::default();
        {
            let mut cookies = self.cookies.lock().expect("lock poisoned");
            for (cookie, sent, received) in moved {
                if let Some(app) = cookies.owner(*cookie, now) {
                    let total = per_app.entry(app.to_string()).or_default();
                    total.0 = total.0.saturating_add(*sent);
                    total.1 = total.1.saturating_add(*received);
                } else {
                    cookies.park(*cookie, *sent, *received, now);
                }
            }
            for (app, sent, received) in cookies.take_named(now) {
                let total = per_app.entry(app).or_default();
                total.0 = total.0.saturating_add(sent);
                total.1 = total.1.saturating_add(received);
            }
        }
        let due = now
            - self
                .traffic_pruned
                .load(std::sync::atomic::Ordering::Relaxed)
            >= 600;
        if per_app.is_empty() && !due {
            return Ok(());
        }
        core.state.with_conn(|conn| {
            let transaction = conn.unchecked_transaction()?;
            for (app, (sent, received)) in &per_app {
                ibexwall_apps::traffic::add(&transaction, app, now, *sent, *received)?;
            }
            if due {
                ibexwall_apps::traffic::prune(&transaction, now)?;
                ibexwall_apps::store::cap(&transaction, ibexwall_apps::store::MAX_APPS)?;
            }
            transaction.commit()?;
            Ok::<_, anyhow::Error>(())
        })?;
        if due {
            self.traffic_pruned
                .store(now, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    /// A connection line as an observation; `None` for what is not traffic
    /// (garbage, unparsable addresses, loopback and unbound sockets).
    fn observation_from(&self, line: &str, now: i64) -> Option<Observation> {
        let parsed = serde_json::from_str::<Line>(line).ok()?;
        // A dual-stack socket reports `::ffff:127.0.0.1` for loopback and
        // `::ffff:a.b.c.d` for an IPv4 peer: both are the plain address.
        let ip = parsed.dst.parse::<IpAddr>().ok()?.to_canonical();
        // Local plumbing is not network traffic: an unbound socket's
        // default destination and loopback services.
        if ip.is_unspecified() || ip.is_loopback() {
            return None;
        }
        let identity = Identity {
            kind: parsed.kind,
            id: parsed.id,
        };
        let exe_path = parsed.exe.filter(|path| !path.is_empty());
        if let Some(cookie) = parsed.cookie {
            let app = ibexwall_apps::app_key(&identity, exe_path.as_deref());
            self.cookies
                .lock()
                .expect("lock poisoned")
                .learn(cookie, app, now);
        }
        Some(Observation {
            identity,
            exe_path,
            exe_hash: parsed.exe_hash,
            package: parsed.package,
            domain: self.lookup_domain(ip, now),
            address: ip.to_string(),
            port: parsed.port,
            now,
            package_db_changed: self.package_db_changed(now),
        })
    }

    fn raise(&self, core: &Core, observation: &Observation, alert: Alert, now: i64) {
        let (kind, severity, app, data) = match &alert {
            Alert::FirstConnection { app, kind } => (
                "apps.first_connection",
                Severity::Info,
                app.clone(),
                serde_json::json!({ "app_kind": kind }),
            ),
            Alert::BinaryChanged {
                app,
                old_hash,
                new_hash,
                ..
            } => (
                "apps.binary_changed",
                Severity::High,
                app.clone(),
                serde_json::json!({ "old_hash": old_hash, "new_hash": new_hash }),
            ),
        };
        let event = Event {
            ts: format_rfc3339(now),
            source: "apps".into(),
            kind: kind.into(),
            severity,
            app: Some(app),
            data,
            untrusted: serde_json::json!({
                "exe_path": observation.exe_path,
                "package": observation.package,
            }),
        };
        core.events.publish(event.clone());
        if let Err(error) = core.state.append_event(&event) {
            tracing::error!(%error, "event persist failed");
        }
    }
}

/// The newest mtime among the package managers' databases under `root`.
pub(crate) fn newest_mtime(root: &Path) -> Option<i64> {
    ["var/lib/rpm", "var/lib/dpkg/status", "var/lib/pacman/local"]
        .iter()
        .filter_map(|relative| std::fs::metadata(root.join(relative)).ok())
        .filter_map(|meta| meta.modified().ok())
        .filter_map(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_secs() as i64)
        .max()
}

fn to_entry(summary: ibexwall_apps::AppSummary) -> AppEntry {
    AppEntry {
        kind: serde_json::to_value(summary.kind)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| "unknown".into()),
        key: summary.key,
        id: summary.id,
        exe_path: summary.exe_path,
        package: summary.package,
        first_seen: format_rfc3339(summary.first_seen),
        last_seen: format_rfc3339(summary.last_seen),
        connections: summary.connections.max(0) as u64,
        destinations: summary.destinations.max(0) as u64,
        mode: String::new(),
        sent_24h: 0,
        received_24h: 0,
    }
}

/// Apps for the Apps screen, most recently active first.
pub fn list_apps(core: &Core) -> Result<Vec<AppEntry>> {
    let now = ibexwall_sys::RealClock.unix_now();
    let (summaries, modes, volume) = core.state.with_conn(|conn| {
        Ok::<_, ibexwall_apps::store::Error>((
            ibexwall_apps::list_apps(conn)?,
            ibexwall_apps::policy::modes(conn)?,
            ibexwall_apps::traffic::last_day(conn, now)?,
        ))
    })?;
    let default = core.state.with_conn(ibexwall_apps::policy::default_mode)?;
    Ok(summaries
        .into_iter()
        .map(|summary| {
            let mode = modes.get(&summary.key).copied().unwrap_or(default);
            let (sent, received) = volume.get(&summary.key).copied().unwrap_or_default();
            let mut entry = to_entry(summary);
            entry.mode = mode.name().into();
            entry.sent_24h = sent;
            entry.received_24h = received;
            entry
        })
        .collect())
}

/// Stores the mode chosen for an app and pushes the new policy.
pub fn set_app_mode(core: &Core, app: &str, mode: ibexwall_apps::policy::Mode) -> Result<()> {
    let now = ibexwall_sys::RealClock.unix_now();
    core.state
        .with_conn(|conn| ibexwall_apps::policy::set_mode(conn, app, mode, now))?;
    core.monitor.refresh_policy(core)
}

pub fn app_destinations(core: &Core, app: &str) -> Result<Vec<AppDestination>> {
    let rows = core
        .state
        .with_conn(|conn| ibexwall_apps::list_destinations(conn, app))?;
    Ok(rows
        .into_iter()
        .map(|row| AppDestination {
            destination: normalize_domain(&row.destination).unwrap_or(row.destination),
            resolved: row.resolved,
            port: row.port,
            count: row.count.max(0) as u64,
            first_seen: format_rfc3339(row.first_seen),
            last_seen: format_rfc3339(row.last_seen),
        })
        .collect())
}

/// The chart of one app, or `None` when `hours` is out of range.
pub fn app_traffic(core: &Core, app: &str, hours: i64) -> Result<Option<Vec<TrafficPoint>>> {
    let now = ibexwall_sys::RealClock.unix_now();
    let points = core
        .state
        .with_conn(|conn| ibexwall_apps::traffic::points(conn, app, now, hours))?;
    Ok(points.map(|points| {
        points
            .into_iter()
            .map(|point| TrafficPoint {
                start: format_rfc3339(point.start),
                sent: point.tx,
                received: point.rx,
            })
            .collect()
    }))
}

/// One answer from the resolver. Untrusted like everything else.
#[derive(Debug, Deserialize)]
struct Answer {
    domain: String,
    ip: String,
    ttl: u32,
}

impl Monitor {
    /// Handles one resolver datagram; anything malformed is ignored.
    pub fn ingest_answer(&self, datagram: &[u8], now: i64) {
        let Ok(answer) = serde_json::from_slice::<Answer>(datagram) else {
            return;
        };
        if let Ok(ip) = answer.ip.parse::<IpAddr>() {
            self.learn(ip, &answer.domain, answer.ttl, now);
        }
    }
}

/// Binds the datagram socket the resolver reports answers to and feeds
/// the correlator until the task is dropped. The runtime directory is shared
/// with the API socket, so the socket itself is the gate: group-only under
/// the real root, and never created open to everyone there.
pub async fn listen_answers(core: Arc<Core>, path: PathBuf) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(&path);
    let socket = tokio::net::UnixDatagram::bind(&path)?;
    open_to_the_resolver(
        &path,
        core.root == Path::new("/"),
        ibexwall_sys::group_id(ibexwall_proto::names::DNS_USER),
    )?;
    // One DNS answer is far below this; a longer datagram is not ours.
    let mut buffer = [0u8; 1024];
    loop {
        let received = socket.recv(&mut buffer).await?;
        let now = ibexwall_sys::RealClock.unix_now();
        core.monitor.ingest_answer(&buffer[..received], now);
    }
}

/// Lets the resolver's group, and no one else, send answers: a local user
/// who could would name other people's connections. Under the real root a
/// missing group or a failed chown is an error (the channel stays off). In
/// a sandbox run as a person there is no one to protect from, so the
/// socket is opened to everyone.
fn open_to_the_resolver(path: &Path, real_root: bool, gid: Option<u32>) -> std::io::Result<()> {
    let denied = match gid {
        Some(gid) => match std::os::unix::fs::lchown(path, None, Some(gid)) {
            Ok(()) => return chmod_socket_no_symlink(path, 0o660),
            Err(error) => error,
        },
        None => std::io::Error::other("the resolver's group does not exist"),
    };
    if real_root {
        let _ = std::fs::remove_file(path);
        return Err(denied);
    }
    tracing::warn!(error = %denied, "the answers socket stays open to all users");
    chmod_socket_no_symlink(path, 0o666)
}

/// Chmods a freshly bound socket, refusing a path that stopped being our
/// socket: `symlink_metadata` does not follow a symlink, so a swapped
/// link is detected instead of chmod'ing whatever it points at. The check
/// narrows the bind-to-chmod window to the microsecond between the two
/// calls; fully closing it needs an fd-based fchmod, which the
/// unsafe-free workspace does not have. The directory is root-owned, so
/// this is defense in depth, not the primary gate.
fn chmod_socket_no_symlink(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let check = |stage: &str| {
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() {
            return Err(std::io::Error::other(format!(
                "{stage}: `{}` is no longer a socket",
                path.display()
            )));
        }
        Ok(())
    };
    check("before chmod")?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    check("after chmod")?;
    Ok(())
}

/// Serves the socket the monitor unit connects to. Only root (or the
/// core's own uid, for the sandbox and tests) may feed it: the lines are
/// data about other users' processes. The loader runs under its own
/// hardened unit (ADR-0032), so systemd, not the core, restarts it.
pub async fn serve_monitor(core: Arc<Core>, path: PathBuf) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    core.monitor
        .set_status(false, Some("waiting for ibexwall-monitor"));
    let own_uid = ibexwall_sys::current_uid();
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // An exhausted file table must not end the monitor
                // socket (same pattern as the varlink serve loop).
                let code = error.raw_os_error();
                if matches!(error.kind(), std::io::ErrorKind::ConnectionAborted)
                    || code == Some(24)
                    || code == Some(23)
                {
                    tracing::warn!(%error, "monitor accept failed; backing off");
                    if code.is_some() {
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                    continue;
                }
                return Err(error.into());
            }
        };
        let allowed = stream
            .peer_cred()
            .map(|cred| cred.uid() == 0 || cred.uid() == own_uid)
            .unwrap_or(false);
        if !allowed {
            tracing::warn!("monitor socket: refused a connection from another user");
            continue;
        }
        let core = Arc::clone(&core);
        let active = Arc::clone(&active);
        tokio::spawn(async move {
            active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            core.monitor.set_status(true, None);
            let (read, mut write) = stream.into_split();
            // The policy goes out on connect and on every change, from
            // its own task so a slow unit never delays ingestion.
            let mut changes = core.monitor.policy.subscribe();
            let mut answers = core.monitor.outbound.subscribe();
            let writer = tokio::spawn(async move {
                use tokio::io::AsyncWriteExt as _;
                let mut send = async |line: &str| {
                    write.write_all(line.as_bytes()).await.is_ok()
                        && write.write_all(b"\n").await.is_ok()
                };
                let first = changes.borrow_and_update().clone();
                if !first.is_empty() && !send(&first).await {
                    return;
                }
                loop {
                    tokio::select! {
                        changed = changes.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            let line = changes.borrow_and_update().clone();
                            if !send(&line).await {
                                return;
                            }
                        }
                        answer = answers.recv() => match answer {
                            Ok(line) => {
                                if !send(&line).await {
                                    return;
                                }
                            }
                            // Lagged: some answers were dropped, which the
                            // unit's timeout covers. Closed: we are done.
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(_) => return,
                        },
                    }
                }
            });
            if let Err(error) = core.monitor.refresh_policy(&core) {
                tracing::error!(%error, "building the app policy failed");
            }
            // The reader only reads; a worker records, in batches.
            let (queue, mut incoming) = tokio::sync::mpsc::channel::<String>(65_536);
            let worker_core = Arc::clone(&core);
            let worker = tokio::task::spawn_blocking(move || {
                while let Some(first) = incoming.blocking_recv() {
                    let mut batch = vec![first];
                    while batch.len() < 1024 {
                        match incoming.try_recv() {
                            Ok(line) => batch.push(line),
                            Err(_) => break,
                        }
                    }
                    let now = ibexwall_sys::RealClock.unix_now();
                    if let Err(error) = worker_core.monitor.ingest_batch(&worker_core, &batch, now)
                    {
                        tracing::error!(%error, "monitor ingest failed");
                    }
                }
            });
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if queue.send(line).await.is_err() {
                    break;
                }
            }
            drop(queue);
            let _ = worker.await;
            writer.abort();
            if active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                core.monitor
                    .set_status(false, Some("ibexwall-monitor disconnected"));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mapped_loopback_is_not_traffic_and_a_mapped_peer_is_its_ipv4_address() {
        let monitor = Monitor::new(std::env::temp_dir());
        let line = |dst: &str| {
            format!(r#"{{"dst":"{dst}","port":443,"kind":"cli","exe":"/usr/bin/curl"}}"#)
        };
        assert!(
            monitor
                .observation_from(&line("::ffff:127.0.0.1"), 1)
                .is_none()
        );
        assert!(monitor.observation_from(&line("::1"), 1).is_none());
        let seen = monitor
            .observation_from(&line("::ffff:93.184.216.34"), 1)
            .unwrap();
        assert_eq!(seen.address, "93.184.216.34");
    }

    #[test]
    fn the_answers_socket_is_never_world_writable_under_the_real_root() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("ibx-answers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("answers.sock");
        std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        // No resolver group: the real root refuses and leaves no socket.
        assert!(open_to_the_resolver(&path, true, None).is_err());
        assert!(!path.exists());
        // A sandbox keeps the open development socket.
        std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        open_to_the_resolver(&path, false, None).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o666);
        std::fs::remove_file(&path).unwrap();
        // With a group it is group-only.
        std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        let gid = std::fs::metadata(&dir).unwrap().gid();
        open_to_the_resolver(&path, true, Some(gid)).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn chmod_refuses_a_swapped_symlink() {
        let dir = std::env::temp_dir().join(format!("ibx-chmod-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.sock");
        std::os::unix::net::UnixDatagram::bind(&victim).unwrap();
        // An attacker unlinks the socket and puts a symlink in its place.
        std::fs::remove_file(&victim).unwrap();
        let link = dir.join("answers.sock");
        std::os::unix::fs::symlink("elsewhere", &link).unwrap();
        let error = chmod_socket_no_symlink(&link, 0o666).unwrap_err();
        assert!(error.to_string().contains("no longer a socket"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn chmod_applies_to_a_real_socket() {
        let dir = std::env::temp_dir().join(format!("ibx-chmod-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("answers.sock");
        std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        chmod_socket_no_symlink(&path, 0o666).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
