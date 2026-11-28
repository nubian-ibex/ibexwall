// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#[test]
fn the_read_commands_print_something_a_person_can_read() {
    use serde_json::json;
    let status = render_status(
        &json!({ "info": { "version": "0.1.0", "api": 1, "distro": "fedora", "kernel": "7.2", "degraded": [] } }),
    );
    assert_eq!(
        status,
        "ibexwalld 0.1.0 (api 1) on fedora, kernel 7.2\nnothing degraded\n"
    );
    let plugins = render_plugins(
        &json!({ "plugins": [{ "id": "net.dns", "enabled": false, "status": "ok", "name": "Secure DNS" }] }),
    );
    assert!(
        plugins.contains("net.dns") && plugins.contains("off") && plugins.contains("Secure DNS")
    );
    assert_eq!(render_findings(&json!({ "findings": [] })), "no findings\n");
    let findings = render_findings(
        &json!({ "findings": [{ "severity": "high", "id": "x.y", "plugin": "p" }] }),
    );
    assert!(findings.contains("high") && findings.contains("x.y"));
    assert_eq!(
        render_history(&json!({ "entries": [] })),
        "no changes yet\n"
    );
    assert_eq!(render_events(&json!({ "events": [] })), "no events yet\n");
    // Text from outside never carries a terminal escape.
    let hostile = render_findings(
        &json!({ "findings": [{ "severity": "low", "id": "\u{1b}[2J", "plugin": "p" }] }),
    );
    assert!(!hostile.contains('\u{1b}'));
}
use super::*;
use serde_json::json;

#[test]
fn control_characters_never_reach_the_terminal() {
    assert_eq!(clean("evil\u{1b}[31m\nname"), "evil?[31m?name");
    let out = render_apps(&json!({
        "monitor": {"running": true, "reason": null},
        "apps": [{
            "key": "cli:/tmp/\u{1b}]0;pwned\u{7}",
            "kind": "cli", "connections": 3, "destinations": 1,
            "last_seen": "2026-11-03T10:00:00Z"
        }]
    }));
    assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out:?}");
    assert!(out.contains("cli:/tmp/?]0;pwned?"));
}

#[test]
fn the_list_says_whether_the_monitor_is_off_and_why() {
    let off = render_apps(&json!({
        "monitor": {"running": false, "reason": "waiting for ibexwall-monitor"},
        "apps": []
    }));
    assert!(off.starts_with("monitor: off (waiting for ibexwall-monitor)"));
    assert!(off.contains("no applications seen yet"));
    let degraded = render_apps(&json!({
        "monitor": {"running": true, "reason": "kernel-side exec capture is off"},
        "apps": []
    }));
    assert!(degraded.starts_with("monitor: running (kernel-side exec capture is off)"));
}

#[test]
fn info_marks_destinations_without_a_domain() {
    let out = render_app_info(
        &json!({"key": "cli:/usr/bin/curl", "kind": "cli", "exe_path": "/usr/bin/curl",
                "package": "curl", "first_seen": "a", "last_seen": "b", "connections": 2}),
        &json!([
            {"destination": "example.com", "resolved": true, "port": 443, "count": 2, "last_seen": "b"},
            {"destination": "203.0.113.7", "resolved": false, "port": 80, "count": 1, "last_seen": "b"}
        ]),
    );
    assert!(out.contains("example.com:443  x2"));
    assert!(out.contains("203.0.113.7:80  x1  last b  (no domain)"));
}

#[test]
fn a_target_becomes_the_plugins_setting() {
    assert_eq!(
        firewall_patch("8080/tcp", true),
        json!({"allow": "8080/tcp"})
    );
    assert_eq!(firewall_patch("22", false), json!({"remove": "22"}));
    assert_eq!(
        firewall_patch("service:http", true),
        json!({"allow_service": "http"})
    );
    assert_eq!(
        firewall_patch("service:http", false),
        json!({"remove_service": "http"})
    );
}

#[test]
fn the_firewall_status_is_readable_and_terminal_safe() {
    let out = render_firewall(&json!({
        "backend": "firewalld", "active": true, "zone": "pub\u{1b}lic",
        "ports": [{"port": 8080, "proto": "tcp"}],
        "services": ["ssh", "http"],
        "listening": [{"port": 22, "proto": "tcp"}],
        "other": ["rich rule: x\u{7}"]
    }));
    assert!(out.starts_with("firewall: firewalld (active), zone pub?lic\n"));
    assert!(out.contains("allowed ports:    8080/tcp"));
    assert!(out.contains("allowed services: ssh, http"));
    assert!(out.contains("listening on every address: 22/tcp"));
    assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'));
    let bare = render_firewall(&json!({
        "backend": "nftables", "active": false,
        "ports": [], "services": [], "listening": [], "other": []
    }));
    assert!(bare.contains("nftables (not active)"));
    assert!(bare.contains("allowed ports:    none"));
}

#[test]
fn the_import_summary_counts_a_dry_run_and_an_apply() {
    use serde_json::json;
    let dry = import_summary(&json!({
        "dry_run": true,
        "settings": [{ "plugin": "net.dns", "key": "provider" }],
        "plugins": [{ "id": "net.vpn", "enabled": false }],
        "locked": ["net.firewall.mode (net.firewall.*)"],
    }));
    assert_eq!(
        dry.lines().collect::<Vec<_>>(),
        [
            "settings: 1 · plugin states: 1 · kept locked: 1",
            "  net.dns · provider",
            "  net.vpn -> off",
            "  locked, kept: net.firewall.mode (net.firewall.*)",
        ]
    );
    let applied = import_summary(&json!({ "settings": 2, "plugins": 0, "locked_kept": 1 }));
    assert_eq!(applied, "settings: 2 · plugin states: 0 · kept locked: 1\n");
}

#[test]
fn system_snapshots_are_named_where_they_matter() {
    use serde_json::json;
    assert_eq!(
        render_apply_snapshot(&json!({ "system_snapshot": { "pre": 4, "post": 5 } })),
        "system snapshot #4-#5 (see `snapper list`)\n"
    );
    assert_eq!(render_apply_snapshot(&json!({ "transaction": {} })), "");
    let history = render_history(&json!({ "entries": [
        { "transaction": "tx-1", "plugin": "p", "result": "committed", "system_snapshot": { "pre": 7 } },
    ] }));
    assert!(history.contains("committed  snapshot #7"));
    assert_eq!(
        render_snapshots(&json!({ "status": {
            "enabled": false, "available": false, "reason": "snapper is not installed",
        } })),
        "system snapshots: off\nnot available here: snapper is not installed\n"
    );
}

/// A core that answers every call with one reply.
struct OneReply(serde_json::Value);

impl ibexwall_varlink::Handler for OneReply {
    fn handle(
        &self,
        _call: ibexwall_varlink::Call,
        out: tokio::sync::mpsc::Sender<ibexwall_varlink::Reply>,
    ) -> ibexwall_varlink::futures_handle::BoxHandle {
        let reply = ibexwall_varlink::Reply::result(self.0.clone());
        ibexwall_varlink::futures_handle::BoxHandle::new(async move {
            let _ = out.send(reply).await;
        })
    }
}

async fn check_against(name: &str, reply: serde_json::Value) -> Result<Finish, CliError> {
    let socket = std::env::temp_dir().join(format!("ibx-cli-{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let info = ibexwall_varlink::ServiceInfo {
        vendor: "test".into(),
        product: "ibexwall".into(),
        version: "1".into(),
        url: String::new(),
        interfaces: Default::default(),
    };
    tokio::spawn(ibexwall_varlink::serve(
        listener,
        info,
        std::sync::Arc::new(OneReply(reply)),
    ));
    let mut client = ibexwall_varlink::Client::connect(&socket).await.unwrap();
    let cli = Cli::parse_from(["ibexctl", "--json", "check"]);
    let result = dispatch(&cli, &mut client).await;
    let _ = std::fs::remove_file(&socket);
    result
}

/// A check that could not run is an error, with findings or without: success
/// would tell a script that the machine was looked at.
#[tokio::test]
async fn a_check_that_could_not_run_is_an_error() {
    let finding = json!({ "severity": "low", "id": "x.y", "plugin": "p" });
    for (name, findings) in [("none", json!([])), ("some", json!([finding]))] {
        let result = check_against(
            name,
            json!({ "findings": findings, "failed": ["system.posture"] }),
        )
        .await;
        let Err(CliError::Other(error)) = result else {
            panic!("{name}: a failed check passed");
        };
        assert!(error.to_string().contains("system.posture"), "{error}");
    }
    assert!(matches!(
        check_against("clean", json!({ "findings": [], "failed": [] })).await,
        Ok(Finish::Done)
    ));
    assert!(matches!(
        check_against("found", json!({ "findings": [finding], "failed": [] })).await,
        Ok(Finish::Findings(1))
    ));
}

#[test]
fn expires_at_reads_a_date_and_refuses_the_rest() {
    use crate::commands::expires_at;
    // End of the named day, so an expiry named on the 1st holds through it.
    assert_eq!(expires_at(Some("2026-12-01")).ok(), Some(Some(1796169599)));
    assert_eq!(expires_at(None).ok(), Some(None));
    for bad in ["1/1/2027", "2027-13-01", "2026-02-30", "next-week", ""] {
        assert!(expires_at(Some(bad)).is_err(), "{bad} passed");
    }
}
