// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeSet;

use super::*;

fn tree(files: &[(&str, &str)]) -> (std::path::PathBuf, Sandbox) {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let root = std::env::temp_dir().join(format!(
        "ibx-hard-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    for (path, text) in files {
        let full = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }
    let sandbox = Sandbox::at(&root);
    (root, sandbox)
}

#[test]
fn the_catalog_is_complete_bilingual_sourced_and_honest_about_risk() {
    let catalog = catalog();
    assert_eq!(catalog.version, 1);
    assert!(catalog.items.len() >= 20);
    let mut ids = BTreeSet::new();
    for item in &catalog.items {
        assert!(ids.insert(item.id.clone()), "{} twice", item.id);
        assert_eq!(
            item.doc, item.id,
            "the page on the site is named after the item"
        );
        assert!(
            ["low", "medium", "high"].contains(&item.risk.as_str()),
            "{}",
            item.id
        );
        for (what, text) in [("title", &item.title), ("summary", &item.summary)] {
            // Every shipped language says it, and says it in its own words.
            for locale in ibexwall_proto::names::LOCALES {
                let said = text.0.get(locale).map_or("", String::as_str);
                assert!(said.len() > 8, "{} {what} in {locale}", item.id);
                if locale != "en" {
                    assert_ne!(
                        said,
                        text.en(),
                        "{} {what} is not translated to {locale}",
                        item.id
                    );
                }
            }
        }
        if let Some(breaks) = &item.breaks {
            for locale in ibexwall_proto::names::LOCALES {
                assert!(
                    breaks.0.get(locale).is_some_and(|s| s.len() > 8),
                    "{} breaks in {locale}",
                    item.id
                );
            }
        }
        // What may break is stated wherever something can.
        assert!(
            item.risk == "low" || item.breaks.is_some(),
            "{}: a {} risk item must say what it can break",
            item.id,
            item.risk
        );
        assert!(
            !(item.recommended && item.risk == "high"),
            "{}: a high-risk item is never pre-ticked",
            item.id
        );
        assert!(!item.sources.is_empty(), "{} cites nothing", item.id);
        for source in &item.sources {
            assert!(
                source.url.starts_with("https://")
                    && !source.name.is_empty()
                    && !source.section.is_empty()
            );
        }
        // The house rule: no em or en dashes in anything the person reads.
        let all: String = [Some(&item.title), Some(&item.summary), item.breaks.as_ref()]
            .into_iter()
            .flatten()
            .flat_map(|text| text.0.values())
            .map(String::as_str)
            .collect();
        assert!(
            !all.contains('\u{2014}') && !all.contains('\u{2013}'),
            "{}",
            item.id
        );
    }
}

#[test]
fn every_item_can_be_applied_by_the_plugin_that_owns_it_and_its_probe_agrees() {
    use ibexwall_plugin_sysctl as sysctl;
    let (root, empty) = tree(&[]);
    for item in &catalog().items {
        match item.apply.plugin.as_str() {
            "system.sysctl" => {
                let config: sysctl::Config = serde_json::from_value(item.apply.patch.clone())
                    .unwrap_or_else(|e| panic!("{}: {e}", item.id));
                let ops =
                    sysctl::plan(&empty, &config).unwrap_or_else(|e| panic!("{}: {e}", item.id));
                assert!(!ops.is_empty());
                // What is applied is exactly what is probed.
                let Probe::Sysctl { keys } = &item.probe else {
                    panic!("{}: a sysctl item has a sysctl probe", item.id)
                };
                let applied: BTreeSet<(String, String)> = config.keys.clone().into_iter().collect();
                let probed: BTreeSet<(String, String)> = keys
                    .iter()
                    .map(|k| (k.key.clone(), k.want.clone()))
                    .collect();
                assert_eq!(applied, probed, "{}", item.id);
            }
            "system.modules" => {
                let config: ibexwall_plugin_modules::Config =
                    serde_json::from_value(item.apply.patch.clone())
                        .unwrap_or_else(|e| panic!("{}: {e}", item.id));
                ibexwall_plugin_modules::plan(&empty, &config)
                    .unwrap_or_else(|e| panic!("{}: {e}", item.id));
                let Probe::Modules { group } = &item.probe else {
                    panic!("{}: a modules item has a modules probe", item.id)
                };
                assert_eq!(config.block, vec![group.clone()], "{}", item.id);
            }
            "system.mounts" => {
                let config: ibexwall_plugin_mounts::Config =
                    serde_json::from_value(item.apply.patch.clone())
                        .unwrap_or_else(|e| panic!("{}: {e}", item.id));
                assert!(config.tmp_noexec);
            }
            other => panic!("{}: unknown plugin {other}", item.id),
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn sysctl_probes_tell_applied_open_and_unknown_and_accept_a_stricter_value() {
    let at_least = Probe::Sysctl {
        keys: vec![KeyWant {
            key: "kernel.perf_event_paranoid".into(),
            want: "2".into(),
            at_least: true,
        }],
    };
    let exact = Probe::Sysctl {
        keys: vec![KeyWant {
            key: "kernel.sysrq".into(),
            want: "0".into(),
            at_least: false,
        }],
    };
    let (r1, stricter) = tree(&[("/proc/sys/kernel/perf_event_paranoid", "3\n")]);
    assert_eq!(status(&stricter, &at_least), Status::Applied);
    let (r2, weaker) = tree(&[
        ("/proc/sys/kernel/perf_event_paranoid", "1\n"),
        ("/proc/sys/kernel/sysrq", "176\n"),
    ]);
    assert_eq!(status(&weaker, &at_least), Status::Open);
    assert_eq!(status(&weaker, &exact), Status::Open);
    // A key the kernel does not have is "cannot tell", never "applied".
    let (r3, none) = tree(&[]);
    assert_eq!(status(&none, &exact), Status::Unknown);
    let (r4, set) = tree(&[("/proc/sys/kernel/sysrq", "0\n")]);
    assert_eq!(status(&set, &exact), Status::Applied);
    for r in [r1, r2, r3, r4] {
        std::fs::remove_dir_all(r).unwrap();
    }
}

#[test]
fn a_module_group_counts_only_when_every_module_is_kept_out_and_comments_do_not_count() {
    let group = ibexwall_plugin_modules::GROUPS
        .iter()
        .find(|g| g.id == "bluetooth")
        .unwrap();
    let all: String = group
        .modules
        .iter()
        .map(|m| format!("install {m} /bin/false\n"))
        .collect();
    let (r1, full) = tree(&[("/etc/modprobe.d/x.conf", &all)]);
    assert_eq!(
        status(
            &full,
            &Probe::Modules {
                group: "bluetooth".into()
            }
        ),
        Status::Applied
    );
    let (r2, half) = tree(&[("/etc/modprobe.d/x.conf", "install bluetooth /bin/false\n")]);
    assert_eq!(
        status(
            &half,
            &Probe::Modules {
                group: "bluetooth".into()
            }
        ),
        Status::Open
    );
    let (r3, commented) = tree(&[(
        "/etc/modprobe.d/x.conf",
        &all.replace("install", "# install"),
    )]);
    assert_eq!(
        status(
            &commented,
            &Probe::Modules {
                group: "bluetooth".into()
            }
        ),
        Status::Open
    );
    // A dash and an underscore name the same module.
    let (r4, dashed) = tree(&[("/etc/modprobe.d/x.conf", "install n_hdlc /bin/false\n")]);
    assert!(blocked(&module_files(&dashed), "n-hdlc"));
    assert_eq!(
        status(
            &full,
            &Probe::Modules {
                group: "no-such-group".into()
            }
        ),
        Status::Unknown
    );
    for r in [r1, r2, r3, r4] {
        std::fs::remove_dir_all(r).unwrap();
    }
}

#[test]
fn a_mount_option_counts_only_on_that_mount_point() {
    let probe = Probe::MountOption {
        path: "/tmp".into(),
        option: "noexec".into(),
    };
    let (r1, on) = tree(&[(
        "/proc/1/mountinfo",
        "25 1 0:22 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n",
    )]);
    assert_eq!(status(&on, &probe), Status::Applied);
    let (r2, off) = tree(&[(
        "/proc/1/mountinfo",
        "25 1 0:22 / /tmp rw,nosuid - tmpfs tmpfs rw\n30 1 8:1 / / rw,noexec - ext4 /dev/sda1 rw\n",
    )]);
    assert_eq!(status(&off, &probe), Status::Open);
    let (r3, nomount) = tree(&[("/proc/1/mountinfo", "30 1 8:1 / / rw - ext4 /dev/sda1 rw\n")]);
    assert_eq!(status(&nomount, &probe), Status::Unknown);
    // PID 1's table unreadable (the plugin's own is distorted by its
    // sandbox): cannot tell, never a verdict.
    let (r4, unreadable) = tree(&[("/proc/mounts", "tmpfs /tmp tmpfs rw,noexec 0 0\n")]);
    assert_eq!(status(&unreadable, &probe), Status::Unknown);
    for r in [r1, r2, r3, r4] {
        std::fs::remove_dir_all(r).unwrap();
    }
}

#[test]
fn the_finding_lists_what_is_applied_open_and_unknown_as_information() {
    let (root, sandbox) = tree(&[
        ("/proc/sys/kernel/kptr_restrict", "2\n"),
        ("/proc/sys/kernel/dmesg_restrict", "0\n"),
    ]);
    let note = report(&sandbox, "x").findings.remove(0);
    assert_eq!(note.severity, Severity::Info);
    assert!(
        note.args["applied"]
            .split(',')
            .any(|i| i == "kernel.kptr-restrict")
    );
    assert!(
        note.args["open"]
            .split(',')
            .any(|i| i == "kernel.dmesg-restrict")
    );
    assert!(
        note.args["unknown"].split(',').any(|i| i == "kernel.sysrq"),
        "no such key in this tree"
    );
    let total: usize = note.args["total"].parse().unwrap();
    let counted: usize = ["applied", "open", "unknown"]
        .iter()
        .map(|k| note.args[*k].split(',').filter(|s| !s.is_empty()).count())
        .sum();
    assert_eq!(total, counted);
    std::fs::remove_dir_all(root).unwrap();
}

/// Compliance profiles name `hardening.state`, so the plugin has to report
/// it as a check; it weighs nothing, because catalog advice never lowers
/// the score.
#[test]
fn the_catalog_state_is_a_check_that_follows_the_recommended_items() {
    let catalog = catalog();
    let sysctls: Vec<(String, String)> = catalog
        .items
        .iter()
        .filter(|i| i.recommended)
        .filter_map(|i| match &i.probe {
            Probe::Sysctl { keys } => Some(keys),
            _ => None,
        })
        .flatten()
        .map(|k| {
            let path = format!("/proc/sys/{}", k.key.replace('.', "/"));
            (path, k.want.clone())
        })
        .collect();
    let blocked: String = catalog
        .items
        .iter()
        .filter(|i| i.recommended)
        .filter_map(|i| match &i.probe {
            Probe::Modules { group } => ibexwall_plugin_modules::GROUPS
                .iter()
                .find(|g| g.id == group),
            _ => None,
        })
        .flat_map(|g| g.modules.iter())
        .map(|m| format!("install {m} /bin/false\n"))
        .collect();
    let mut files: Vec<(&str, &str)> = sysctls
        .iter()
        .map(|(p, v)| (p.as_str(), v.as_str()))
        .collect();
    files.push(("/etc/modprobe.d/x.conf", &blocked));
    let check = |sandbox: &Sandbox| {
        let results = report(sandbox, "t").results;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id, "hardening.state");
        assert_eq!(results[0].severity.weight(), 0);
        results[0].outcome
    };

    let (r1, applied) = tree(&files);
    assert_eq!(check(&applied), CheckOutcome::Pass);

    // A kernel without one of the keys: cannot tell, never a pass.
    let (r2, unknown) = tree(&files[1..]);
    assert_eq!(check(&unknown), CheckOutcome::NotAssessed);

    // One recommended item open outweighs the unknown one.
    let mut weaker = files[1..].to_vec();
    weaker.pop();
    let (r3, open) = tree(&weaker);
    assert_eq!(check(&open), CheckOutcome::Fail);

    for r in [r1, r2, r3] {
        std::fs::remove_dir_all(r).unwrap();
    }
}

#[test]
fn turning_user_namespaces_off_warns_about_system_services_too() {
    // colord, upower and irqbalance sandbox themselves with PrivateUsers= and
    // fail to start at boot when the limit is 0; the warning must say so in
    // every language, and `systemd` is the word they share.
    let catalog = catalog();
    let item = catalog
        .items
        .iter()
        .find(|i| i.id == "kernel.user-namespaces")
        .expect("the item exists");
    let breaks = item.breaks.as_ref().expect("it says what it breaks");
    assert_eq!(breaks.0.len(), 5);
    for (lang, text) in &breaks.0 {
        assert!(text.contains("systemd"), "{lang}: {text}");
    }
}
