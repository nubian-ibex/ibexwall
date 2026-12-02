// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! Bytes per program over time (ADR-0053). Minute buckets answer the chart of
//! the last day or two; hour buckets keep the longer history at a size that
//! does not grow with the number of programs times the minutes in 90 days.
//! Totals only: nothing here says what was in the traffic.

use std::collections::HashMap;

use rusqlite::{Connection, params};

use crate::store::Error;

pub const SCHEMA: &str = "CREATE TABLE app_traffic_minute (
         app_key TEXT NOT NULL REFERENCES apps(key) ON DELETE CASCADE,
         bucket INTEGER NOT NULL,
         tx INTEGER NOT NULL,
         rx INTEGER NOT NULL,
         PRIMARY KEY (app_key, bucket)
     ) WITHOUT ROWID;
     CREATE TABLE app_traffic_hour (
         app_key TEXT NOT NULL REFERENCES apps(key) ON DELETE CASCADE,
         bucket INTEGER NOT NULL,
         tx INTEGER NOT NULL,
         rx INTEGER NOT NULL,
         PRIMARY KEY (app_key, bucket)
     ) WITHOUT ROWID;";

const MINUTE: i64 = 60;
const HOUR: i64 = 3600;
/// A chart of up to this many hours is drawn from the minute buckets.
pub const MINUTE_RESOLUTION_HOURS: i64 = 48;
/// The size of one point of such a chart.
const FINE_POINT: i64 = 15 * MINUTE;
/// How long the minute buckets are kept, and the hour ones.
const KEEP_MINUTES: i64 = 48 * HOUR;
const KEEP_HOURS: i64 = 90 * 24 * HOUR;
/// The longest chart asked for: the retention of the hour buckets.
pub const MAX_HOURS: i64 = 90 * 24;

/// One point of a chart: what the program moved from `start` for the length
/// of the chart's step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point {
    pub start: i64,
    pub tx: u64,
    pub rx: u64,
}

/// Adds bytes moved at `now` to a program. `false` when the program is not
/// known (its connection was never recorded, or it was forgotten): the
/// bytes then belong to nobody, and are dropped.
pub fn add(conn: &Connection, app_key: &str, now: i64, tx: u64, rx: u64) -> Result<bool, Error> {
    let known: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM apps WHERE key = ?1)",
        params![app_key],
        |row| row.get(0),
    )?;
    if !known {
        return Ok(false);
    }
    let (tx, rx) = (clamp(tx), clamp(rx));
    for (table, step) in [("app_traffic_minute", MINUTE), ("app_traffic_hour", HOUR)] {
        conn.execute(
            &format!(
                "INSERT INTO {table} (app_key, bucket, tx, rx) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (app_key, bucket)
                 DO UPDATE SET tx = tx + excluded.tx, rx = rx + excluded.rx"
            ),
            params![app_key, now - now.rem_euclid(step), tx, rx],
        )?;
    }
    Ok(true)
}

/// SQLite integers are signed 64 bit: a counter that large is not real.
fn clamp(bytes: u64) -> i64 {
    i64::try_from(bytes).unwrap_or(i64::MAX / 4)
}

/// What every program moved in the last 24 hours, as `(sent, received)`.
pub fn last_day(conn: &Connection, now: i64) -> Result<HashMap<String, (u64, u64)>, Error> {
    let mut stmt = conn.prepare(
        "SELECT app_key, SUM(tx), SUM(rx) FROM app_traffic_minute
         WHERE bucket > ?1 GROUP BY app_key",
    )?;
    let rows = stmt.query_map(params![now - 24 * HOUR], |row| {
        Ok((
            row.get::<_, String>(0)?,
            (
                row.get::<_, i64>(1)?.max(0) as u64,
                row.get::<_, i64>(2)?.max(0) as u64,
            ),
        ))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The chart of one program for the last `hours` hours, oldest first, with
/// a point for every step even when nothing moved: 15 minutes up to 48 hours,
/// an hour beyond. `None` when `hours` is out of range.
pub fn points(
    conn: &Connection,
    app_key: &str,
    now: i64,
    hours: i64,
) -> Result<Option<Vec<Point>>, Error> {
    if !(1..=MAX_HOURS).contains(&hours) {
        return Ok(None);
    }
    let (table, step, count) = if hours <= MINUTE_RESOLUTION_HOURS {
        ("app_traffic_minute", FINE_POINT, hours * HOUR / FINE_POINT)
    } else {
        ("app_traffic_hour", HOUR, hours)
    };
    let last = now - now.rem_euclid(step);
    let first = last - (count - 1) * step;
    let mut series: Vec<Point> = (0..count)
        .map(|index| Point {
            start: first + index * step,
            tx: 0,
            rx: 0,
        })
        .collect();
    let mut stmt = conn.prepare(&format!(
        "SELECT bucket, tx, rx FROM {table} WHERE app_key = ?1 AND bucket >= ?2"
    ))?;
    let rows = stmt.query_map(params![app_key, first], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    for row in rows {
        let (bucket, tx, rx) = row?;
        let index = (bucket - first).div_euclid(step);
        if let Some(point) = usize::try_from(index).ok().and_then(|i| series.get_mut(i)) {
            point.tx += tx.max(0) as u64;
            point.rx += rx.max(0) as u64;
        }
    }
    Ok(Some(series))
}

/// Forgets what is past its retention.
pub fn prune(conn: &Connection, now: i64) -> Result<(), Error> {
    conn.execute(
        "DELETE FROM app_traffic_minute WHERE bucket < ?1",
        params![now - KEEP_MINUTES],
    )?;
    conn.execute(
        "DELETE FROM app_traffic_hour WHERE bucket < ?1",
        params![now - KEEP_HOURS],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{self, Observation};
    use ibexwall_identity::{AppKind, Identity};

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(store::SCHEMA).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let seen = Observation {
            identity: Identity {
                kind: AppKind::Cli,
                id: String::new(),
            },
            exe_path: Some("/usr/bin/curl".into()),
            exe_hash: None,
            package: None,
            domain: None,
            address: "203.0.113.1".into(),
            port: 443,
            now: 1,
            package_db_changed: None,
        };
        store::record(&conn, &seen).unwrap();
        conn
    }

    const APP: &str = "cli:/usr/bin/curl";
    /// Aligned to an hour and to 15 minutes.
    const T: i64 = 1_800_000_000;

    #[test]
    fn bytes_add_up_in_the_minute_and_the_hour() {
        let conn = db();
        assert!(add(&conn, APP, T + 5, 100, 10).unwrap());
        assert!(add(&conn, APP, T + 50, 1, 2).unwrap());
        assert!(add(&conn, APP, T + 65, 7, 0).unwrap());
        let minutes: Vec<(i64, i64, i64)> = conn
            .prepare("SELECT bucket, tx, rx FROM app_traffic_minute ORDER BY bucket")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(minutes, vec![(T, 101, 12), (T + 60, 7, 0)]);
        let hour: (i64, i64) = conn
            .query_row("SELECT tx, rx FROM app_traffic_hour", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(hour, (108, 12));
    }

    #[test]
    fn bytes_of_an_unknown_program_are_dropped() {
        let conn = db();
        assert!(!add(&conn, "cli:/usr/bin/nobody", T, 5, 5).unwrap());
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM app_traffic_minute", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn the_last_day_counts_only_the_last_day() {
        let conn = db();
        add(&conn, APP, T - 25 * HOUR, 1000, 1000).unwrap();
        add(&conn, APP, T - 23 * HOUR, 5, 6).unwrap();
        add(&conn, APP, T, 1, 1).unwrap();
        assert_eq!(last_day(&conn, T).unwrap()[APP], (6, 7));
    }

    #[test]
    fn a_day_is_ninety_six_points_with_the_gaps_filled() {
        let conn = db();
        add(&conn, APP, T - 3600, 10, 1).unwrap();
        add(&conn, APP, T - 3600 + 899, 5, 1).unwrap();
        add(&conn, APP, T + 100, 7, 0).unwrap();
        let series = points(&conn, APP, T + 200, 24).unwrap().unwrap();
        assert_eq!(series.len(), 96);
        assert_eq!(series.last().unwrap().start, T);
        assert_eq!(series[0].start, T - 95 * 900);
        let at = |start: i64| series.iter().find(|p| p.start == start).unwrap();
        assert_eq!((at(T - 3600).tx, at(T - 3600).rx), (15, 2));
        assert_eq!(at(T).tx, 7);
        assert_eq!(series.iter().map(|p| p.tx).sum::<u64>(), 22);
    }

    #[test]
    fn a_long_chart_uses_the_hours() {
        let conn = db();
        add(&conn, APP, T - 10 * 24 * HOUR, 9, 9).unwrap();
        let series = points(&conn, APP, T, 24 * 30).unwrap().unwrap();
        assert_eq!(series.len(), 24 * 30);
        assert_eq!(series.iter().map(|p| p.tx).sum::<u64>(), 9);
        assert_eq!(series[1].start - series[0].start, HOUR);
    }

    #[test]
    fn hours_out_of_range_are_refused() {
        let conn = db();
        assert!(points(&conn, APP, T, 0).unwrap().is_none());
        assert!(points(&conn, APP, T, MAX_HOURS + 1).unwrap().is_none());
    }

    #[test]
    fn retention_is_two_days_of_minutes_and_ninety_of_hours() {
        let conn = db();
        add(&conn, APP, T - 49 * HOUR, 1, 1).unwrap();
        add(&conn, APP, T - 89 * 24 * HOUR, 2, 2).unwrap();
        add(&conn, APP, T - 91 * 24 * HOUR, 3, 3).unwrap();
        prune(&conn, T).unwrap();
        let count = |table: &str| -> i64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count("app_traffic_minute"), 0);
        assert_eq!(count("app_traffic_hour"), 2);
    }

    #[test]
    fn forgetting_a_program_forgets_its_traffic() {
        let conn = db();
        add(&conn, APP, T, 1, 1).unwrap();
        store::prune(&conn, i64::MAX).unwrap();
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM app_traffic_hour", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn an_absurd_counter_does_not_overflow() {
        let conn = db();
        add(&conn, APP, T, u64::MAX, u64::MAX).unwrap();
        add(&conn, APP, T, u64::MAX, u64::MAX).unwrap();
        assert!(last_day(&conn, T).unwrap()[APP].0 > 0);
    }
}
