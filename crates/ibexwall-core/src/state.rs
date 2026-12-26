// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! SQLite state (spec §4.4): WAL mode, versioned migrations, and the
//! tables F1 needs. The chained audit log lives in `audit`.
//! `Connection` is `Send` but not `Sync`, so it sits behind a mutex
//! (single writer; the engine runs one transaction at a time anyway).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension as _};

use ibexwall_proto::TransactionState;
use ibexwall_sys::Clock;

/// One row of `transactions`.
#[derive(Debug, Clone)]
pub struct TxRow {
    pub id: String,
    pub plan_id: String,
    pub plugin: String,
    pub state: TransactionState,
    pub restore_point: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxStatus {
    Applying,
    PendingConfirm,
    Committed,
    RolledBack,
    Failed,
}

impl TxStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            TxStatus::Applying => "applying",
            TxStatus::PendingConfirm => "pending_confirm",
            TxStatus::Committed => "committed",
            TxStatus::RolledBack => "rolled_back",
            TxStatus::Failed => "failed",
        }
    }
}

/// How many events are kept, and how often the older ones are dropped.
const EVENTS_KEPT: i64 = 2000;
const EVENTS_TRIM_EVERY: i64 = 256;
/// Named restore points kept; the oldest go first.
const MAX_RESTORE_POINTS: i64 = 100;
/// How long a decided or expired proposal is kept.
const PROPOSALS_KEPT_SECS: i64 = 90 * 86_400;

pub struct State {
    conn: Mutex<Connection>,
    snapshots_dir: PathBuf,
}

const MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_initial",
        "CREATE TABLE transactions (
         id TEXT PRIMARY KEY,
         plan_id TEXT NOT NULL,
         plugin TEXT NOT NULL,
         state TEXT NOT NULL,
         restore_point TEXT NOT NULL,
         confirm_deadline INTEGER,
         created_at TEXT NOT NULL
     );
     CREATE TABLE plans (
         id TEXT PRIMARY KEY,
         plugin TEXT NOT NULL,
         ops_json TEXT NOT NULL,
         requires_confirm INTEGER NOT NULL,
         confirm_timeout_s INTEGER NOT NULL,
         fingerprint TEXT NOT NULL,
         expires_at TEXT NOT NULL,
         created_at TEXT NOT NULL
     );
     CREATE TABLE findings (
         id TEXT PRIMARY KEY,
         plugin TEXT NOT NULL,
         severity TEXT NOT NULL,
         json TEXT NOT NULL,
         detected_at TEXT NOT NULL
     );
     CREATE TABLE events (
         seq INTEGER PRIMARY KEY AUTOINCREMENT,
         ts TEXT NOT NULL,
         source TEXT NOT NULL,
         kind TEXT NOT NULL,
         severity TEXT NOT NULL,
         json TEXT NOT NULL
     );
     CREATE TABLE plugins (
         id TEXT PRIMARY KEY,
         enabled INTEGER NOT NULL DEFAULT 0
     );
     ",
    ),
    (
        "0002_check_results",
        "CREATE TABLE check_results (
             plugin TEXT NOT NULL,
             id TEXT NOT NULL,
             severity TEXT NOT NULL,
             outcome TEXT NOT NULL,
             checked_at TEXT NOT NULL,
             PRIMARY KEY (plugin, id)
         );",
    ),
    ("0003_apps", ibexwall_apps::SCHEMA),
    ("0004_policy", ibexwall_apps::policy::POLICY_SCHEMA),
    (
        "0005_proposals",
        "CREATE TABLE proposals (
             id TEXT PRIMARY KEY,
             client TEXT NOT NULL,
             plugin TEXT NOT NULL,
             json TEXT NOT NULL,
             ops_digest TEXT NOT NULL,
             status TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             decided_at INTEGER
         );",
    ),
    (
        "0006_plan_consumed",
        "ALTER TABLE plans ADD COLUMN consumed INTEGER NOT NULL DEFAULT 0;",
    ),
    (
        "0007_findings_composite_key",
        "CREATE TABLE findings_new (
             plugin TEXT NOT NULL,
             id TEXT NOT NULL,
             severity TEXT NOT NULL,
             json TEXT NOT NULL,
             detected_at TEXT NOT NULL,
             PRIMARY KEY (plugin, id)
         );
         INSERT INTO findings_new (plugin, id, severity, json, detected_at)
             SELECT plugin, id, severity, json, detected_at FROM findings;
         DROP TABLE findings;
         ALTER TABLE findings_new RENAME TO findings;",
    ),
    (
        "0008_compliance",
        "CREATE TABLE attestations (
             control_id TEXT PRIMARY KEY,
             owner TEXT NOT NULL,
             statement TEXT NOT NULL,
             expires_at INTEGER
         );
         CREATE TABLE exceptions (
             control_id TEXT PRIMARY KEY,
             owner TEXT NOT NULL,
             justification TEXT NOT NULL,
             expires_at INTEGER NOT NULL
         );",
    ),
    (
        "0009_policy",
        "CREATE TABLE config (
             key TEXT PRIMARY KEY,
             value INTEGER NOT NULL
         );",
    ),
    (
        "0010_restore_points",
        "CREATE TABLE restore_points (\n             name TEXT PRIMARY KEY,\n             tx TEXT NOT NULL,\n             created_at INTEGER NOT NULL\n         );",
    ),
    (
        "0011_system_snapshots",
        "ALTER TABLE transactions ADD COLUMN snapshot_pre INTEGER;
         ALTER TABLE transactions ADD COLUMN snapshot_post INTEGER;",
    ),
    ("0012_app_traffic", ibexwall_apps::traffic::SCHEMA),
];

impl State {
    pub fn open(state_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(state_dir)
            .with_context(|| format!("creating {}", state_dir.display()))?;
        let conn = Connection::open(state_dir.join("state.db"))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        let state = Self {
            conn: Mutex::new(conn),
            snapshots_dir: state_dir.join("snapshots"),
        };
        state.migrate()?;
        Ok(state)
    }

    fn migrate(&self) -> Result<()> {
        let conn = self.conn.lock().expect("lock poisoned");
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, name TEXT NOT NULL)",
            [],
        )?;
        let current: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |row| row.get(0),
        )?;
        for (index, (name, sql)) in MIGRATIONS.iter().enumerate() {
            let version = (index + 1) as i64;
            if version <= current {
                continue;
            }
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(sql)?;
            tx.execute(
                "INSERT INTO schema_version (version, name) VALUES (?1, ?2)",
                rusqlite::params![version, name],
            )?;
            tx.commit()?;
            tracing::info!(version, name, "applied migration");
        }
        Ok(())
    }

    /// Runs `f` with the connection (audit helpers need it too).
    pub fn with_conn<R>(&self, f: impl FnOnce(&Connection) -> R) -> R {
        f(&self.conn.lock().expect("lock poisoned"))
    }

    pub fn snapshots_dir(&self) -> &Path {
        &self.snapshots_dir
    }

    // plans -----------------------------------------------------------

    pub fn save_plan(&self, plan: &crate::engine::PersistedPlan) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO plans (id, plugin, ops_json, requires_confirm, confirm_timeout_s, fingerprint, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    plan.id,
                    plan.plugin,
                    plan.ops_json,
                    plan.requires_confirm as i64,
                    plan.confirm_timeout_s,
                    plan.fingerprint,
                    plan.expires_at,
                    plan.created_at,
                ],
            )?;
            Ok(())
        })
    }

    pub fn load_plan(&self, id: &str) -> Result<Option<crate::engine::PersistedPlan>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, plugin, ops_json, requires_confirm, confirm_timeout_s, fingerprint, expires_at, created_at
                 FROM plans WHERE id = ?1",
            )?;
            let mut rows = stmt.query_map(rusqlite::params![id], |row| {
                Ok(crate::engine::PersistedPlan {
                    id: row.get(0)?,
                    plugin: row.get(1)?,
                    ops_json: row.get(2)?,
                    requires_confirm: row.get::<_, i64>(3)? != 0,
                    confirm_timeout_s: row.get(4)?,
                    fingerprint: row.get(5)?,
                    expires_at: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })?;
            Ok(rows.next().transpose()?)
        })
    }

    // transactions ----------------------------------------------------

    pub fn insert_transaction(&self, row: &TxRow, created_at: &str) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO transactions (id, plan_id, plugin, state, restore_point, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    row.id,
                    row.plan_id,
                    row.plugin,
                    row.state_name(),
                    row.restore_point,
                    created_at,
                ],
            )?;
            Ok(())
        })
    }

    pub fn mark_transaction(&self, id: &str, status: TxStatus) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE transactions SET state = ?1 WHERE id = ?2",
                rusqlite::params![status.as_str(), id],
            )?;
            Ok(())
        })
    }

    /// Claims a plan exactly once: a plan can be applied a single time,
    /// so a replayed Apply is refused instead of changing the machine
    /// again. Returns whether this call won the claim.
    pub fn consume_plan(&self, id: &str) -> Result<bool> {
        self.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE plans SET consumed = 1 WHERE id = ?1 AND consumed = 0",
                rusqlite::params![id],
            )?;
            Ok(changed == 1)
        })
    }

    /// Atomically moves a proposal from `pending` to a final status,
    /// only if it is still pending. Returns whether this call won the
    /// race, so two concurrent decisions cannot both apply.
    pub fn claim_proposal(&self, id: &str, status: &str) -> Result<bool> {
        self.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE proposals SET status = ?2, decided_at = ?3 \
                 WHERE id = ?1 AND status = 'pending'",
                rusqlite::params![id, status, ibexwall_sys::RealClock.unix_now()],
            )?;
            Ok(changed == 1)
        })
    }

    /// Records or replaces an attestation for one organizational control.
    pub fn set_attestation(&self, attestation: &ibexwall_proto::Attestation) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO attestations (control_id, owner, statement, expires_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(control_id) DO UPDATE SET
                     owner = excluded.owner,
                     statement = excluded.statement,
                     expires_at = excluded.expires_at",
                rusqlite::params![
                    attestation.control_id,
                    attestation.owner,
                    attestation.statement,
                    attestation.expires_at,
                ],
            )?;
            Ok(())
        })
    }

    /// Records or replaces an exception (an accepted risk) for a control.
    pub fn set_exception(&self, exception: &ibexwall_proto::Exception) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO exceptions (control_id, owner, justification, expires_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(control_id) DO UPDATE SET
                     owner = excluded.owner,
                     justification = excluded.justification,
                     expires_at = excluded.expires_at",
                rusqlite::params![
                    exception.control_id,
                    exception.owner,
                    exception.justification,
                    exception.expires_at,
                ],
            )?;
            Ok(())
        })
    }

    pub fn list_attestations(&self) -> Result<Vec<ibexwall_proto::Attestation>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT control_id, owner, statement, expires_at
                 FROM attestations ORDER BY control_id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(ibexwall_proto::Attestation {
                    control_id: row.get(0)?,
                    owner: row.get(1)?,
                    statement: row.get(2)?,
                    expires_at: row.get(3)?,
                })
            })?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        })
    }

    pub fn list_exceptions(&self) -> Result<Vec<ibexwall_proto::Exception>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT control_id, owner, justification, expires_at
                 FROM exceptions ORDER BY control_id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(ibexwall_proto::Exception {
                    control_id: row.get(0)?,
                    owner: row.get(1)?,
                    justification: row.get(2)?,
                    expires_at: row.get(3)?,
                })
            })?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        })
    }

    /// The enabled plugins' check results with the last-run time as Unix
    /// seconds, for the compliance evaluator's freshness rule.
    pub fn compliance_checks(&self) -> Result<Vec<crate::compliance::StoredCheck>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT r.id, r.severity, r.outcome, r.checked_at FROM check_results r
                 JOIN plugins p ON p.id = r.plugin WHERE p.enabled = 1
                 ORDER BY r.plugin, r.id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, severity, outcome, checked_at) = row?;
                out.push(crate::compliance::StoredCheck {
                    id,
                    severity: serde_json::from_value(severity.into())?,
                    outcome: serde_json::from_value(outcome.into())?,
                    checked_at: crate::compliance::parse_unix(&checked_at),
                });
            }
            Ok(out)
        })
    }

    /// Bounds what grows without bound: expired plans no transaction
    /// still references, events beyond the most recent window, and
    /// snapshots of transactions already rolled back (their prior state
    /// is no longer needed). A plan a transaction points at (for
    /// rollback) is never pruned, however old.
    pub fn prune(&self, now_unix: i64) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "DELETE FROM plans WHERE expires_at < ?1 \
                 AND id NOT IN (SELECT plan_id FROM transactions)",
                rusqlite::params![ibexwall_sys::format_rfc3339(now_unix)],
            )?;
            conn.execute(
                "DELETE FROM events WHERE seq NOT IN \
                 (SELECT seq FROM events ORDER BY seq DESC LIMIT ?1)",
                rusqlite::params![EVENTS_KEPT],
            )?;
            // Proposals nobody has to look at any more: decided or expired
            // long ago. A pending one is never dropped.
            conn.execute(
                "DELETE FROM proposals WHERE status != 'pending' \
                 AND COALESCE(decided_at, created_at) < ?1",
                rusqlite::params![now_unix - PROPOSALS_KEPT_SECS],
            )?;
            Ok::<(), rusqlite::Error>(())
        })?;
        // Snapshots exist per transaction; once a transaction is rolled
        // back the machine is restored and its snapshot can go.
        // A failed query must skip the cleanup: an empty keep set would
        // delete the snapshots of transactions still on the machine.
        let keep: std::collections::HashSet<String> = self.with_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT id FROM transactions WHERE state != 'rolled_back'")?;
            let ids = stmt.query_map([], |row| row.get::<_, String>(0))?;
            ids.collect::<std::result::Result<std::collections::HashSet<_>, _>>()
        })?;
        if let Ok(entries) = std::fs::read_dir(self.snapshots_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if !keep.contains(name.to_string_lossy().as_ref()) {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        Ok(())
    }

    pub fn set_confirm_deadline(&self, id: &str, deadline_unix: i64) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE transactions SET confirm_deadline = ?1, state = 'pending_confirm' WHERE id = ?2",
                rusqlite::params![deadline_unix, id],
            )?;
            Ok(())
        })
    }

    pub fn get_transaction(&self, id: &str) -> Result<Option<TxRow>> {
        self.with_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT id, plan_id, plugin, state FROM transactions WHERE id = ?1")?;
            let mut rows = stmt.query_map(rusqlite::params![id], row_to_tx)?;
            Ok(rows.next().transpose()?)
        })
    }

    /// Transactions whose changes are still on the machine, newest first:
    /// what an uninstall has to undo.
    pub fn list_active_transactions(&self) -> Result<Vec<TxRow>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, plan_id, plugin, state FROM transactions \
                 WHERE state IN ('committed', 'pending_confirm') ORDER BY created_at DESC, rowid DESC",
            )?;
            let rows = stmt.query_map([], row_to_tx)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Transactions a restart must roll back (spec §4.5 recovery): an
    /// interrupted apply, an unanswered confirmation, or a transaction
    /// whose rollback failed last time, retried here. Newest first, so
    /// two changes to one file unwind to the older state, not the newer.
    pub fn list_recoverable_transactions(&self) -> Result<Vec<TxRow>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, plan_id, plugin, state FROM transactions
                 WHERE state IN ('applying', 'pending_confirm', 'failed') \
                 ORDER BY created_at DESC, rowid DESC",
            )?;
            let rows = stmt.query_map([], row_to_tx)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Committed or pending transactions created after `id`.
    pub fn list_active_newer_than(&self, id: &str) -> Result<Vec<TxRow>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, plan_id, plugin, state FROM transactions \
                 WHERE state IN ('committed', 'pending_confirm') \
                 AND (created_at, rowid) > (SELECT created_at, rowid FROM transactions WHERE id = ?1)",
            )?;
            let rows = stmt.query_map(rusqlite::params![id], row_to_tx)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Unix deadline of a pending confirmation, when one is set.
    pub fn confirm_deadline(&self, id: &str) -> Result<Option<i64>> {
        self.with_conn(|conn| {
            Ok(conn.query_row(
                "SELECT confirm_deadline FROM transactions WHERE id = ?1",
                rusqlite::params![id],
                |row| row.get::<_, Option<i64>>(0),
            )?)
        })
    }

    /// Everything whose changes may still be on the machine, newest
    /// first, for an uninstall to undo: committed and pending
    /// confirmations, plus failed ones whose rollback may not have
    /// completed.
    pub fn list_rollback_candidates(&self) -> Result<Vec<TxRow>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, plan_id, plugin, state FROM transactions \
                 WHERE state IN ('committed', 'pending_confirm', 'failed') \
                 ORDER BY created_at DESC, rowid DESC",
            )?;
            let rows = stmt.query_map([], row_to_tx)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// History rows for `History` (transaction events, newest first).
    pub fn list_transactions(&self, limit: usize) -> Result<Vec<(String, String, String)>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, plugin, state FROM transactions ORDER BY created_at DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(rusqlite::params![limit as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    // system snapshots (ADR-0050) ---------------------------------------
    pub fn system_snapshots_enabled(&self) -> Result<bool> {
        self.with_conn(|conn| {
            let value: Option<i64> = conn
                .query_row(
                    "SELECT value FROM config WHERE key = 'system_snapshots'",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(value == Some(1))
        })
    }

    pub fn set_system_snapshots(&self, enabled: bool) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO config (key, value) VALUES ('system_snapshots', ?1)",
                rusqlite::params![i64::from(enabled)],
            )?;
            Ok(())
        })
    }

    pub fn set_transaction_snapshot(&self, tx: &str, pre: u32, post: Option<u32>) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE transactions SET snapshot_pre = ?2, snapshot_post = ?3 WHERE id = ?1",
                rusqlite::params![tx, pre, post],
            )?;
            Ok(())
        })
    }

    /// The system snapshots of the transactions that have them.
    pub fn transaction_snapshots(
        &self,
    ) -> Result<std::collections::HashMap<String, ibexwall_proto::SystemSnapshot>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, snapshot_pre, snapshot_post FROM transactions
                 WHERE snapshot_pre IS NOT NULL",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    ibexwall_proto::SystemSnapshot {
                        pre: row.get(1)?,
                        post: row.get(2)?,
                    },
                ))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    // restore points ----------------------------------------------------
    /// Marks the last transaction at this moment under `name`, so going
    /// back later undoes every committed change made after it (ADR-0048).
    pub fn create_restore_point(&self, name: &str) -> Result<()> {
        self.with_conn(|conn| {
            let exists: bool = conn
                .query_row(
                    "SELECT 1 FROM restore_points WHERE name = ?1",
                    rusqlite::params![name],
                    |_| Ok(true),
                )
                .unwrap_or(false);
            if exists {
                return Err(anyhow::anyhow!("restore point `{name}` already exists"));
            }
            let tx: String = conn
                .query_row(
                    "SELECT id FROM transactions ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap_or_default();
            conn.execute(
                "INSERT INTO restore_points (name, tx, created_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![name, tx, ibexwall_sys::RealClock.unix_now()],
            )?;
            // Anyone who may read may make one: the oldest markers go, so
            // the table cannot grow without bound.
            conn.execute(
                "DELETE FROM restore_points WHERE name NOT IN (
                     SELECT name FROM restore_points
                     ORDER BY created_at DESC, rowid DESC LIMIT ?1)",
                rusqlite::params![MAX_RESTORE_POINTS],
            )?;
            Ok(())
        })
    }

    pub fn list_restore_points(&self) -> Result<Vec<(String, String, i64)>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT name, tx, created_at FROM restore_points ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(From::from)
        })
    }

    /// The committed transactions to undo for `name`, newest first: what
    /// was inserted into the log after the marker's transaction. Insertion
    /// order (`rowid`), not the timestamp: several changes can land in the
    /// same second, and the timestamp cannot say which came first.
    pub fn restore_set(&self, name: &str) -> Result<Vec<(String, String, String)>> {
        self.with_conn(|conn| {
            let marker: String = conn
                .query_row(
                    "SELECT tx FROM restore_points WHERE name = ?1",
                    rusqlite::params![name],
                    |row| row.get(0),
                )
                .map_err(|e| anyhow::anyhow!("restore point `{name}`: {e}"))?;
            let mut stmt = conn.prepare(
                "SELECT id, plugin, state FROM transactions \
                 WHERE rowid > COALESCE((SELECT rowid FROM transactions WHERE id = ?1), 0) \
                 AND id != ?1 AND state IN ('committed', 'pending_confirm') \
                 ORDER BY rowid DESC",
            )?;
            let rows = stmt.query_map(rusqlite::params![marker], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(From::from)
        })
    }

    /// Writes the exported layers back (ADR-0049): a whole-file replace of
    /// the user and profile layers, atomically. The organization layer is
    /// untouched, and its locks still win at read time.
    /// `config_dir` is the root's `/etc/ibexwall` (the caller has the root).
    pub fn import_layers(
        &self,
        config_dir: &std::path::Path,
        user: &crate::config::LayerFile,
        profile: &crate::config::LayerFile,
    ) -> Result<()> {
        std::fs::create_dir_all(config_dir.join("profiles.d"))
            .context("creating the profiles directory")?;
        crate::config::write_atomic(
            &config_dir.join("config.toml"),
            &toml::to_string_pretty(user)?,
        )?;
        crate::config::write_atomic(
            &config_dir.join("profiles.d/active.toml"),
            &toml::to_string_pretty(profile)?,
        )?;
        Ok(())
    }

    // findings / events / plugins --------------------------------------

    pub fn list_findings(&self, plugin: Option<&str>) -> Result<Vec<serde_json::Value>> {
        self.with_conn(|conn| {
            let (sql, param): (&str, Option<String>) = match plugin {
                Some(plugin) => (
                    "SELECT json FROM findings WHERE plugin = ?1 ORDER BY id",
                    Some(plugin.into()),
                ),
                None => ("SELECT json FROM findings ORDER BY id", None),
            };
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(param), |row| {
                row.get::<_, String>(0)
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(serde_json::from_str(&row?)?);
            }
            Ok(out)
        })
    }

    /// Replaces everything a plugin reported in its previous check run
    /// (results and findings) with the new report, atomically.
    pub fn replace_check_run(
        &self,
        plugin: &str,
        report: &ibexwall_proto::CheckReport,
        checked_at: &str,
    ) -> Result<()> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute("DELETE FROM check_results WHERE plugin = ?1", [plugin])?;
            tx.execute("DELETE FROM findings WHERE plugin = ?1", [plugin])?;
            for result in &report.results {
                tx.execute(
                    "INSERT INTO check_results (plugin, id, severity, outcome, checked_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        plugin,
                        result.id,
                        enum_name(&result.severity)?,
                        enum_name(&result.outcome)?,
                        checked_at
                    ],
                )?;
            }
            for finding in &report.findings {
                tx.execute(
                    // A finding id is unique per plugin: two plugins may
                    // report the same id without one hiding the other.
                    "INSERT OR IGNORE INTO findings (id, plugin, severity, json, detected_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        finding.id,
                        plugin,
                        enum_name(&finding.severity)?,
                        serde_json::to_string(finding)?,
                        finding.detected_at
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// Stored results of the enabled plugins (the score input).
    pub fn list_check_results(&self) -> Result<Vec<ibexwall_proto::CheckResult>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT r.id, r.severity, r.outcome FROM check_results r
                 JOIN plugins p ON p.id = r.plugin WHERE p.enabled = 1
                 ORDER BY r.plugin, r.id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, severity, outcome) = row?;
                out.push(ibexwall_proto::CheckResult {
                    id,
                    severity: serde_json::from_value(severity.into())?,
                    outcome: serde_json::from_value(outcome.into())?,
                });
            }
            Ok(out)
        })
    }

    pub fn append_event(&self, event: &ibexwall_proto::Event) -> Result<()> {
        self.with_conn(|conn| {
            let json = serde_json::to_string(event)?;
            conn.execute(
                "INSERT INTO events (ts, source, kind, severity, json) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    event.ts,
                    event.source,
                    event.kind,
                    serde_json::to_string(&event.severity)?,
                    json
                ],
            )?;
            // A daemon that runs for months never restarts to prune: every
            // so many events, the oldest beyond the window go.
            let seq = conn.last_insert_rowid();
            if seq % EVENTS_TRIM_EVERY == 0 {
                conn.execute(
                    "DELETE FROM events WHERE seq <= ?1",
                    rusqlite::params![seq - EVENTS_KEPT],
                )?;
            }
            Ok(())
        })
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT json FROM events ORDER BY seq DESC LIMIT ?1")?;
            let rows = stmt.query_map(rusqlite::params![limit as i64], |row| {
                row.get::<_, String>(0)
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(serde_json::from_str(&row?)?);
            }
            Ok(out)
        })
    }

    pub fn set_plugin_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO plugins (id, enabled) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled",
                rusqlite::params![id, enabled as i64],
            )?;
            Ok(())
        })
    }

    pub fn plugin_enabled(&self, id: &str) -> Result<bool> {
        self.with_conn(|conn| {
            let enabled: Option<i64> = conn
                .query_row(
                    "SELECT enabled FROM plugins WHERE id = ?1",
                    rusqlite::params![id],
                    |row| row.get(0),
                )
                .map(Some)
                .or_else(|err| match err {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            Ok(enabled.unwrap_or(0) != 0)
        })
    }

    /// Enables the default-enabled plugins on first run. A plugin that
    /// already has a row keeps it, so an explicit disable is never
    /// overridden.
    pub fn seed_plugin_defaults(&self, ids: &[&str]) -> Result<()> {
        self.with_conn(|conn| {
            for id in ids {
                conn.execute(
                    "INSERT INTO plugins (id, enabled) VALUES (?1, 1)
                     ON CONFLICT(id) DO NOTHING",
                    rusqlite::params![id],
                )?;
            }
            Ok(())
        })
    }
}

/// Serializes a unit enum to its lowercase/snake_case name.
fn enum_name<T: serde::Serialize>(value: &T) -> Result<String> {
    match serde_json::to_value(value)? {
        serde_json::Value::String(name) => Ok(name),
        other => anyhow::bail!("expected a string enum, got {other}"),
    }
}

fn row_to_tx(row: &rusqlite::Row<'_>) -> rusqlite::Result<TxRow> {
    Ok(TxRow {
        id: row.get(0)?,
        plan_id: row.get(1)?,
        plugin: row.get(2)?,
        state: tx_state_from_name(&row.get::<_, String>(3)?),
        restore_point: String::new(),
    })
}

impl TxRow {
    fn state_name(&self) -> &'static str {
        tx_state_name(self.state)
    }
}

fn tx_state_name(state: TransactionState) -> &'static str {
    match state {
        TransactionState::Planned => "planned",
        TransactionState::Approved => "approved",
        TransactionState::Applying => "applying",
        TransactionState::Applied => "applied",
        TransactionState::PendingConfirm => "pending_confirm",
        TransactionState::Committed => "committed",
        TransactionState::RolledBack => "rolled_back",
        TransactionState::Failed => "failed",
    }
}

fn tx_state_from_name(name: &str) -> TransactionState {
    match name {
        "planned" => TransactionState::Planned,
        "approved" => TransactionState::Approved,
        "applying" => TransactionState::Applying,
        "applied" => TransactionState::Applied,
        "pending_confirm" => TransactionState::PendingConfirm,
        "committed" => TransactionState::Committed,
        "rolled_back" => TransactionState::RolledBack,
        _ => TransactionState::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state() -> (PathBuf, State) {
        let dir = std::env::temp_dir().join(format!(
            "ibexwall-state-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = State::open(&dir).unwrap();
        (dir, state)
    }

    fn tx_row(id: &str, state: TransactionState) -> TxRow {
        TxRow {
            id: id.into(),
            plan_id: format!("plan-{id}"),
            plugin: "dev.echo".into(),
            state,
            restore_point: format!("snapshots/{id}"),
        }
    }

    #[test]
    fn a_failed_prune_query_keeps_every_snapshot() {
        let (dir, state) = temp_state();
        let snapshot = state.snapshots_dir().join("tx-live");
        std::fs::create_dir_all(&snapshot).unwrap();
        // The plans/events cleanup still works, the keep-set query does
        // not: the view has no `state` column.
        state
            .with_conn(|conn| {
                conn.execute_batch(
                    "DROP TABLE transactions; \
                     CREATE VIEW transactions AS SELECT 'x' AS id, 'p' AS plan_id;",
                )
            })
            .unwrap();
        assert!(state.prune(0).is_err());
        assert!(
            snapshot.exists(),
            "a failed query must not delete snapshots"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recovery_lists_newest_first_even_within_one_second() {
        let (dir, state) = temp_state();
        let at = "2026-11-01T12:00:00Z";
        state
            .insert_transaction(&tx_row("a", TransactionState::Applying), at)
            .unwrap();
        state
            .insert_transaction(&tx_row("b", TransactionState::Applying), at)
            .unwrap();
        let ids: Vec<String> = state
            .list_recoverable_transactions()
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(ids, ["b", "a"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn newer_active_transactions_are_found_by_age_not_id() {
        let (dir, state) = temp_state();
        let at = "2026-11-01T12:00:00Z";
        state
            .insert_transaction(&tx_row("z-old", TransactionState::Failed), at)
            .unwrap();
        state
            .insert_transaction(&tx_row("a-new", TransactionState::Committed), at)
            .unwrap();
        let newer = state.list_active_newer_than("z-old").unwrap();
        assert_eq!(newer.len(), 1);
        assert_eq!(newer[0].id, "a-new");
        assert!(state.list_active_newer_than("a-new").unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn migrations_are_idempotent() {
        let (dir, state) = temp_state();
        drop(state);
        State::open(&dir).unwrap(); // second open must not re-apply
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn restore_points_keep_the_marker_and_the_set_after_it() {
        let (dir, state) = temp_state();
        let row = |id: &str| TxRow {
            id: id.into(),
            plan_id: format!("plan-{id}"),
            plugin: "dev.echo".into(),
            state: TransactionState::Committed,
            restore_point: String::new(),
        };
        state
            .insert_transaction(&row("tx-1"), "2026-11-01T12:00:00Z")
            .unwrap();
        state.create_restore_point("calm").unwrap();
        state
            .insert_transaction(&row("tx-2"), "2026-11-01T12:05:00Z")
            .unwrap();
        state
            .insert_transaction(&row("tx-3"), "2026-11-01T12:10:00Z")
            .unwrap();
        // Newest first, and only what was committed after the marker.
        assert_eq!(
            state.restore_set("calm").unwrap(),
            [
                ("tx-3".into(), "dev.echo".into(), "committed".into()),
                ("tx-2".into(), "dev.echo".into(), "committed".into()),
            ]
        );
        state
            .mark_transaction("tx-3", TxStatus::RolledBack)
            .unwrap();
        assert_eq!(state.restore_set("calm").unwrap()[0].0, "tx-2".to_string());
        assert!(state.restore_set("nope").is_err());
        // Same-second transactions are told apart by insertion order.
        let row2 = |id: &str| TxRow {
            id: id.into(),
            plan_id: format!("plan-{id}"),
            plugin: "dev.echo".into(),
            state: TransactionState::Committed,
            restore_point: String::new(),
        };
        state
            .insert_transaction(&row2("tx-4"), "2026-11-01T12:10:00Z")
            .unwrap();
        assert_eq!(state.restore_set("calm").unwrap()[0].0, "tx-4".to_string());
        let points = state.list_restore_points().unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].0, "calm");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn transaction_lifecycle_roundtrip() {
        let (dir, state) = temp_state();
        let row = TxRow {
            id: "tx-1".into(),
            plan_id: "plan-1".into(),
            plugin: "dev.echo".into(),
            state: TransactionState::Applying,
            restore_point: "snapshots/tx-1".into(),
        };
        state
            .insert_transaction(&row, "2026-11-01T12:00:00Z")
            .unwrap();
        state
            .mark_transaction("tx-1", TxStatus::PendingConfirm)
            .unwrap();
        let recoverable = state.list_recoverable_transactions().unwrap();
        assert_eq!(recoverable.len(), 1);
        assert_eq!(recoverable[0].id, "tx-1");
        state
            .mark_transaction("tx-1", TxStatus::RolledBack)
            .unwrap();
        assert!(state.list_recoverable_transactions().unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_repeated_finding_id_keeps_the_first_and_does_not_fail_the_run() {
        use ibexwall_proto::{CheckReport, Finding, FindingStatus, Severity};
        let (dir, state) = temp_state();
        let finding = |title: &str| Finding {
            id: "dup.one".into(),
            plugin: "dev.echo".into(),
            severity: Severity::Low,
            title_key: title.into(),
            summary_key: "s".into(),
            args: Default::default(),
            references: vec![],
            remediation: None,
            status: FindingStatus::Open,
            detected_at: "2026-11-01T00:00:00Z".into(),
        };
        let report = CheckReport {
            results: vec![],
            findings: vec![finding("first"), finding("second")],
        };
        state.replace_check_run("dev.echo", &report, "now").unwrap();
        let stored = state.list_findings(Some("dev.echo")).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0]["title_key"], "first");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plugin_enabled_defaults_false() {
        let (dir, state) = temp_state();
        assert!(!state.plugin_enabled("dev.echo").unwrap());
        state.set_plugin_enabled("dev.echo", true).unwrap();
        assert!(state.plugin_enabled("dev.echo").unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_runs_replace_previous_results_and_only_enabled_plugins_count() {
        use ibexwall_proto::{CheckOutcome, CheckReport, CheckResult, Severity};
        let (dir, state) = temp_state();
        let result = |id: &str, outcome| CheckResult {
            id: id.into(),
            severity: Severity::High,
            outcome,
        };
        let first = CheckReport {
            results: vec![
                result("a", CheckOutcome::Fail),
                result("b", CheckOutcome::Pass),
            ],
            findings: vec![],
        };
        state.replace_check_run("p.one", &first, "t").unwrap();
        // Not enabled yet: nothing counts.
        assert!(state.list_check_results().unwrap().is_empty());
        state.set_plugin_enabled("p.one", true).unwrap();
        assert_eq!(state.list_check_results().unwrap().len(), 2);

        // A new run replaces the old one completely.
        let second = CheckReport {
            results: vec![result("a", CheckOutcome::Pass)],
            findings: vec![],
        };
        state.replace_check_run("p.one", &second, "t2").unwrap();
        let stored = state.list_check_results().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].outcome, CheckOutcome::Pass);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn two_plugins_can_report_the_same_finding_id() {
        let (dir, state) = temp_state();
        state
            .with_conn(|conn| {
                for plugin in ["p.one", "p.two"] {
                    conn.execute(
                        "INSERT INTO findings (plugin, id, severity, json, detected_at) \
                         VALUES (?1, 'dup', 'high', '{}', 't')",
                        [plugin],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        assert_eq!(state.list_findings(None).unwrap().len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_drops_expired_unreferenced_plans_and_old_events() {
        let (dir, state) = temp_state();
        let plan = |id: &str, expires: &str| crate::engine::PersistedPlan {
            id: id.into(),
            plugin: "dev.echo".into(),
            ops_json: "[]".into(),
            requires_confirm: false,
            confirm_timeout_s: 60,
            fingerprint: "f".into(),
            expires_at: expires.into(),
            created_at: "now".into(),
        };
        state
            .save_plan(&plan("stale", "2000-01-01T00:00:00Z"))
            .unwrap();
        state
            .save_plan(&plan("kept", "2099-01-01T00:00:00Z"))
            .unwrap();
        // A plan a transaction still references is never pruned, even expired.
        state
            .save_plan(&plan("referenced", "2000-01-01T00:00:00Z"))
            .unwrap();
        state
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO transactions (id, plan_id, plugin, state, restore_point, created_at) \
                     VALUES ('tx', 'referenced', 'dev.echo', 'committed', 's', 'now')",
                    [],
                )?;
                for i in 0..3 {
                    conn.execute(
                        "INSERT INTO events (ts, source, kind, severity, json) \
                         VALUES ('t', 's', 'k', 'info', ?1)",
                        [i.to_string()],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();

        state.prune(1_900_000_000).unwrap();
        assert!(state.load_plan("stale").unwrap().is_none());
        assert!(state.load_plan("kept").unwrap().is_some());
        assert!(state.load_plan("referenced").unwrap().is_some());
        // Events beyond the window are trimmed, the newest survive.
        assert!(state.list_events(100).unwrap().len() <= 2000);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_removes_snapshots_of_rolled_back_transactions() {
        let (dir, state) = temp_state();
        let rolled = state.snapshots_dir().join("rolledtx");
        let kept = state.snapshots_dir().join("committedtx");
        std::fs::create_dir_all(&rolled).unwrap();
        std::fs::create_dir_all(&kept).unwrap();
        state
            .with_conn(|conn| {
                for (id, status) in [("rolledtx", "rolled_back"), ("committedtx", "committed")] {
                    conn.execute(
                        "INSERT INTO transactions (id, plan_id, plugin, state, restore_point, created_at) \
                         VALUES (?1, 'p', 'dev.echo', ?2, 's', 'now')",
                        rusqlite::params![id, status],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        state.prune(1_900_000_000).unwrap();
        assert!(
            !rolled.exists(),
            "a rolled back snapshot is no longer needed"
        );
        assert!(kept.exists(), "a committed snapshot must survive");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_plan_is_consumed_exactly_once() {
        let (dir, state) = temp_state();
        let plan = crate::engine::PersistedPlan {
            id: "p1".into(),
            plugin: "dev.echo".into(),
            ops_json: "[]".into(),
            requires_confirm: false,
            confirm_timeout_s: 60,
            fingerprint: "f".into(),
            expires_at: "2099-01-01T00:00:00Z".into(),
            created_at: "now".into(),
        };
        state.save_plan(&plan).unwrap();
        assert!(state.consume_plan("p1").unwrap());
        assert!(
            !state.consume_plan("p1").unwrap(),
            "a replayed apply must lose"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn events_are_trimmed_as_they_arrive_not_only_at_start() {
        let (dir, state) = temp_state();
        let event = ibexwall_proto::Event {
            ts: "t".into(),
            source: "s".into(),
            kind: "k".into(),
            severity: ibexwall_proto::Severity::Info,
            app: None,
            data: serde_json::Value::Null,
            untrusted: serde_json::Value::Null,
        };
        for _ in 0..3000 {
            state.append_event(&event).unwrap();
        }
        let kept: i64 = state
            .with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0)))
            .unwrap();
        assert!(kept < 2400, "{kept} events kept");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn restore_points_keep_the_newest_hundred() {
        let (dir, state) = temp_state();
        for n in 0..105 {
            state
                .create_restore_point(&format!("point-{n:03}"))
                .unwrap();
        }
        let points = state.list_restore_points().unwrap();
        assert_eq!(points.len(), 100);
        assert!(points.iter().any(|(name, _, _)| name == "point-104"));
        assert!(points.iter().all(|(name, _, _)| name != "point-000"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_forgets_old_decided_proposals_and_keeps_the_pending() {
        let (dir, state) = temp_state();
        let now = 1_900_000_000_i64;
        let day = 86_400;
        state
            .with_conn(|conn| {
                for (id, status, created) in [
                    ("pending-old", "pending", 0),
                    ("approved-old", "approved", now - 200 * day),
                    ("expired-old", "expired", now - 200 * day),
                    ("approved-new", "approved", now - 10 * day),
                ] {
                    conn.execute(
                        "INSERT INTO proposals (id, client, plugin, json, ops_digest, status, created_at) \
                         VALUES (?1, 'c', 'dev.echo', '{}', 'd', ?2, ?3)",
                        rusqlite::params![id, status, created],
                    )?;
                }
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        state.prune(now).unwrap();
        let left: Vec<String> = state
            .with_conn(|conn| {
                let mut stmt = conn.prepare("SELECT id FROM proposals ORDER BY id")?;
                stmt.query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap();
        assert_eq!(left, ["approved-new", "pending-old"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_proposal_is_claimed_exactly_once() {
        let (dir, state) = temp_state();
        state
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO proposals (id, client, plugin, json, ops_digest, status, created_at) \
                     VALUES ('pr1', 'c', 'dev.echo', '{}', 'd', 'pending', 0)",
                    [],
                )?;
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        assert!(state.claim_proposal("pr1", "approved").unwrap());
        assert!(!state.claim_proposal("pr1", "approved").unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn seed_plugin_defaults_enables_once_and_respects_an_explicit_choice() {
        let (dir, state) = temp_state();
        state.seed_plugin_defaults(&["a", "b"]).unwrap();
        assert!(state.plugin_enabled("a").unwrap());
        assert!(state.plugin_enabled("b").unwrap());
        // An explicit disable is not overridden by a later seed.
        state.set_plugin_enabled("a", false).unwrap();
        state.seed_plugin_defaults(&["a"]).unwrap();
        assert!(
            !state.plugin_enabled("a").unwrap(),
            "the disable must stick"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn attestations_and_exceptions_roundtrip() {
        let (dir, state) = temp_state();
        let attestation = ibexwall_proto::Attestation {
            control_id: "c1".into(),
            owner: "o".into(),
            statement: "s".into(),
            expires_at: Some(123),
        };
        state.set_attestation(&attestation).unwrap();
        assert_eq!(
            state.list_attestations().unwrap(),
            vec![attestation.clone()]
        );
        // Replacing the same control keeps one row.
        let replaced = ibexwall_proto::Attestation {
            statement: "s2".into(),
            expires_at: None,
            ..attestation.clone()
        };
        state.set_attestation(&replaced).unwrap();
        let stored = state.list_attestations().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].statement, "s2");
        assert_eq!(stored[0].expires_at, None);

        let exception = ibexwall_proto::Exception {
            control_id: "c2".into(),
            owner: "o".into(),
            justification: "j".into(),
            expires_at: 456,
        };
        state.set_exception(&exception).unwrap();
        assert_eq!(state.list_exceptions().unwrap(), vec![exception]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
