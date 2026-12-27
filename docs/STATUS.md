<!-- SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# STATUS

Last updated: 2026-12-27 (0.10.0 tagged and pushed; the draft release awaits review)

## Current phase

**v0.10 "act on what it shows"**, plan in `docs/plans/v0.10-act-on-what-it-shows.md`,
on branch `v0.8.0-dev`, all commits signed. The work is done and the version
is 0.10.0; what ships is in the CHANGELOG. Pushed on 2026-12-27 with the
signed tag `v0.10.0` on `dc203ea`; the release workflow succeeded and made a
draft of 35 files, whose signatures and checksums `cargo xtask verify-release`
accepts with the key published at ibexwall.com/security. To publish: review the
draft and publish it, then the AUR and COPR (deferred, they need the
maintainer's accounts). Done in this phase:

- W3 security, W1 and W2 screens, W4 monitor: chunk resend, IPv6-mapped
  addresses, an apps cap, policy builds that skip and report the rules the
  kernel cannot hold, the loader seeding EXES from `/proc`.
- W5 packages: the mcp and desktop packages have their own scripts in rpm,
  deb and pacman; an upgrade restarts the resolver and monitor; `verify` in
  sysctl, updates, modules and mounts rereads the real state.
- W6 engine: a change that cannot be snapshotted is closed, one that cannot
  be recorded is undone at once, an unreadable audit log is an error, events,
  restore points and proposals are bounded, the monitor choice is written
  before the unit moves, `RunChecks` no longer adds an audit row, and a
  bundle bound to a sandbox root never reaches the real systemd.
- W4 kernel side, each with a scenario that failed before: a blocked program
  stays blocked through 20000 execs and in a child it forks (the pid table is
  a plain map, filled at exec, copied at fork, cleared at exit); a rule on
  `/usr/bin/curl` also holds for `/bin/curl`; a socket that carries its own
  mark (a VPN bypass) is not asked and keeps it; an Ask answer is no longer
  inherited by another process that draws the same 16-bit id; the loader tells
  the core when it refuses a policy.
- Found by the matrix: the OpenSCAP plugin could not plan or read its report
  on Fedora 45, where the data stream is 22 MB and the report 15 MB, past
  the 8 MiB read limit. Fixed (`Sandbox::file_contains`, `read_up_to`).
- `cargo xtask vm-test --phase f10`, `f6` and `desktop` pass on Fedora,
  Debian, Ubuntu 24.04, Ubuntu 26.04, Arch and openSUSE with these changes
  (f6: 11 scenarios on each, so the monitor changes run on six kernels;
  desktop: 13 on each).
- W7, openSUSE: every phase now runs and passes on Leap 16.0 (`f0` to `f11b`,
  `dns-nm`, `desktop`, `audit`, `snapshots`). `f3`, `f4`, `f5`, `audit` and
  `snapshots` came first (16, all, all, 13 and all scenarios), and failed for
  four reasons. The harness installed packages with dnf, apt and pacman only
  (zypper added). Two were product defects found on the way: `net.dns` could
  not see a running dnscrypt-proxy because openSUSE keeps its configuration at
  `root:dnscrypt` 0750 and the plugin runs as its own user (it is now found
  with its settings unknown), and `system.ssh` read only `/etc/ssh/sshd_config`
  while Leap 16 ships `/usr/etc/ssh/sshd_config`, so a machine that runs sshd
  got "no SSH server to judge" (it now reads the file under `/usr/etc`, and
  the manifest lets the sandbox see it). The fourth was a race in the `f5`
  test server that made `p4` fail and leave a firewall change behind, which
  failed `p1` and `p2` after it.
- The rest of the phases (`f7`, `f9`, `f11a`, `dns-nm`) found three more
  defects, each fixed with a test that failed first. They are one class: Leap
  16 keeps the vendor files under `/usr/etc` and makes the `/etc` one only when
  somebody edits it, so `net.nts` (chrony.conf and chrony.d), `system.posture`
  (sudoers) and `system.accounts` (login.defs, sudoers) saw nothing, as
  `system.ssh` had. `Sandbox::config_path` returns the `/etc` file, else the
  `/usr/etc` one. The third: the open-ports scan left an empty report
  because nmap's SELinux domain on openSUSE cannot write a descriptor it
  inherits for a file under `/var/lib` (a systemd `truncate:` or `append:`
  output and a shell redirect all came out empty); the unit now pipes nmap
  into `cat`. `f11a` `c2` was a stale test that expected 26 controls and had
  failed on every distro since the Baseline became 24 (it reads the profile's
  own counts now); `f7` `m3a` assumed no finding at all without Lynis, which
  Fedora's own `audit.auditd` contradicts (it looks at `audit.lynis` only).
- The `distros` list of the manifests names openSUSE for every plugin whose
  phases pass there, except `system.updates` and `vuln.cves`, and a test in
  `ibexwall-proto` fails on an unknown or repeated system or a matrix
  distribution left out without a reason (ADR-0056, option C).
- The hardening item that turns off unprivileged user namespaces now warns
  about systemd services too (`PrivateUsers=`: colord and upower failed at boot
  with it applied on the openSUSE VM), in the catalog, the sysctl plugin and
  the docs, in five languages.
- ADRs 0055 to 0057 are written and proposed, none implemented: the program
  identity in the kernel (path or `(dev, inode)`; a spike on three distros
  comes first), what to do with the `distros` field (C is done, the notice of
  B is open) and the traffic of accepted connections and loopback. Each ends
  with the decision it needs from the maintainer.
- `system.updates` and `vuln.cves` now say why they are not applicable
  (openSUSE, and Arch without `arch-audit`): an information note naming the
  distribution, with the install command where there is one.
- A real install: the VirtualBox VM `OpenSuSE Leap` (172.22.2.117, Leap 16.1,
  SELinux enforcing, DNS through IbexWall) was upgraded from 0.7.0 to this
  tree, twice. Services, DNS, the nft tables, the SELinux module and the 8
  recorded transactions were as before, with no AVC denial. On it `system.ssh`
  went from "absent" to the real settings. The snapshot
  `before-ibexwall-upgrade-2026-12-27` holds the 0.7.0 state; delete it when
  it is no longer needed. `rpm-build`, `selinux-policy-devel` and `make` were
  installed there to build the packages.

Found and not changed: `system.accounts` (`file_perms`) and `net.firewall`
still read only the `/etc` file where the distribution keeps one under
`/usr/etc`. The Flatcar VM answers ssh again, now at 172.22.2.110 (host key
alias 172.22.2.105; it has docker and no IbexWall, and nothing was run on it);
the `audit` phase got its busybox image from the local docker daemon. Guest `#DF` panics
(environmental) hit `f3` once.

Verified in this stretch: `f10`, `f7`, `f9`, `f3` and `f11a` on Fedora,
Debian, Ubuntu 24.04, Ubuntu 26.04 and Arch (with `f7` on Fedora rerun after
the `m3a` fix), and `f6` (11 scenarios) and `desktop` (13) on all six. On
openSUSE, `f7`, `f9`, `f10`, `f3`, `f11a`, `f6` and `desktop` after the last
product change, and `f0`, `f1`, `f2`, `f8`, `f11b` and `dns-nm` before the `/usr/etc`
and nmap changes, and were not rerun after them.

Not verified: the openSUSE phases ran on Leap 16.0 and the real VM is 16.1;
`device.usb` and `system.firmware` pass on the "does not apply" path in a
virtual machine, so their openSUSE entry rests on that; the new notes in the
Tauri UI, the loader's refusal notice on a real kernel (only the core's end of
it is tested), the Ask broker change on more than Fedora (it is plain
userspace), whether dnf5 reads `automatic.d` (needs a Fedora VM), the rpm spec
and the deb and arch builds outside f10, the `/proc` seeding against a real
`/proc`. Seen once and not reproduced: `f6` scenario `m4` on Fedora ended with
the ssh status 255 (not the scenario's own failure) with the VM healthy; the
same code passed on the rerun and on the other five distros.

Still to do: Ask for UDP that never connects (the sendmsg hook does not mark;
whether `bpf_setsockopt` is allowed there needs a kernel experiment), an
answer line that names the pid and cgroup so two flows waiting under one id
are told apart, the rest of W7 (AUR and COPR need the maintainer's accounts and are
deferred; ADRs 0055 to 0057 need decisions before any of them is built), the
release. The CHANGELOG has its Unreleased entry. The docs were regenerated,
committed in `ibexwall-docs` and deployed to docs.ibexwall.com on 2026-12-27
(checked over HTTP in English, Portuguese and German); the site was not
touched.

**Now: 0.8.0 published; the next work is 0.9** on branch `v0.8.0-dev`, plan approved in
`docs/plans/v0.8-checks-and-scans.md`. This session (2026-11-28, autonomous):

- Found by checking the four new profiles against the documents
  themselves: several references named another requirement or one no check
  can show. The profiles were rewritten on the source text (BSI now includes
  SYS.2.3, the Linux client module; ANSSI cites the recommendation each
  check relates to; NSA/CISA rests on AA23-278A and the UEFI Secure Boot
  sheet; GDPR leaves the testing process to a person), and the site and the
  docs were corrected and redeployed.
- Found by a new f10 scenario (`s4`: every check a profile names must be
  reported, and an attestation and an exception must count): four checks the
  profiles named were never reported, so their controls stayed "not
  assessed" on every machine and no report could be complete. Fixed: the
  hardening catalog reports whether its recommended items are in place
  (information severity, so catalog advice still does not move the score),
  the ClamAV signature check is reported as pass or fail instead of only as
  a failure, and the profiles name the checks that measure updates and
  firmware instead of three posture placeholders that always answer not
  assessed.
- Found on the matrix: the compliance screen counted an accepted exception
  and a not-applicable control toward its 100% line (fixed with a UI test);
  the vulnerability check drew AppArmor and SELinux denials from the
  package managers' cache and state, and the apt one could fail the removal
  that ran at the same time (the cache is kept in memory now; the SELinux
  policy lets the plugin write the package managers' own state); one arch
  desktop run failed d5/d6/d8 at the first interactive prompt and passed on
  the rerun, recorded as a flake.
- The release artifacts built earlier are stale (they carry the compliance
  defects); they are rebuilt after the matrix passes. The local tag v0.8.0
  was deleted for pointing at the defective commit and is recreated on the
  final one. The first tag push caught a packaging miss: the rpm, deb and
  arch package versions live in their own files, which the 0.8.0 bump had
  not touched, so the draft shipped 0.8.0 code in packages named 0.7.0.
  The three say 0.8.0 now; the tag was moved and the draft rebuilt clean
  (35 assets, all 0.8.0).
- The release work is done and verified: version bumped to 0.8.0 (workspace,
  MCP, plugins, Tauri, UI), CHANGELOG dated 2026-11-28, and the release
  artifacts built and verified locally (`cargo xtask release --version
  0.8.0`: the core tar.gz with SBOM and provenance, checksums and
  signatures; the dev key signs, so a maintainer re-signs before publishing).
  Published 2026-11-28: the workflow's draft was reviewed (16 checksums
  and 17 signatures verify against the release's own key, which is the
  repository secret's, not the dev key) and it went out as latest. The
  release key is still not on ibexwall.com/security, whose text says it
  arrives before 1.0; decide whether that moves to 0.9. The package
  repositories (COPR/AUR) stay maintainer actions from here: both flows
  verified green against the published release (AUR on arch, COPR on
  fedora), the AUR directory for 0.8.0 is generated at `../aur`, and
  pushing to the AUR and pointing COPR at `.copr/` need the maintainer's
  accounts (P-xx). The v0.9 plan in
  `docs/plans/v0.9-apps-and-reach.md` (B-01 Apps screen, ADR-0052 with the
  ask-path test, openSUSE Leap 16, the repository flows) is approved.
- The acceptance matrix on the final commits: `f10` and `desktop` green on
  all five distros, and the extra phases the 0.7.0 matrix ran are green
  again: `f3` on Fedora, Debian and Arch, `f5` and `firewall-on` on
  Fedora and Debian, `audit` on Fedora, Debian and Arch, `snapshots` on Fedora, Debian and Arch, and `dns-nm` on
  Fedora and Arch. Three first-round failures were environmental and passed
  on the rerun: an arch desktop flake at the first interactive prompt, an
  ssh race during the failsafe reboot in `f3` on arch, and the DNS latency
  budget on Fedora (wide-area tail noise; inside budget on the rerun). One
  was real: the audit scenario pulled its container image from a registry
  inside the guest and the pull could not complete there twice on Debian
  (the host reaches the registry fine); the harness now ships a saved image
  and the scenario stops depending on the network.
- The compliance round completed: the four new profiles (BSI IT-Grundschutz,
  ANSSI BP-028, GDPR art. 32, NSA/CISA) written from official sources and
  validated by the profiles' script, by the app's tests and on the real VMs
  (openSUSE, Kubuntu, EndeavourOS, Fedora: 10 profiles listed and
  evaluated). Flatcar re-validated as documented (no rpm/dpkg/pacman, no
  GUI; ssh only as `core@`). The attest/exception path is covered by the
  e2e test; the same flow on a real VM could not be finished because the
  target VMs went down (see below).
- The audit phase, run on arch for the first time, found a real defect:
  arch ships systemd's userdb bridge as `AuthorizedKeysCommand`, which the
  ssh plugin treated as proof of a usable key, so password sign-in could be
  turned off with none and lock new logins out (A-03). The plugin now
  treats a configured command as unproven (its output cannot be read); the
  person who checked says so with `confirm_keys`, as where AppArmor hides
  `~/.ssh`. Verified by a new unit test and the audit phase.
- The same phase exposed two harness defects, fixed: the Debian image's
  package lists can be stale or absent (docker.io was never installed and
  the failure surfaced two scenarios later, silently; apt updates first
  now), and Debian's updated docker.io split the client into `docker-cli`,
  so the container scenario had a daemon and no client. The scenario also
  loads its container image from a file the harness ships, instead of
  pulling from a registry inside the guest.
- 0.9 W2 is done (ADR-0052, option D): the exec path is recorded by a raw
  tracepoint, attached through `bpf()`, with one offset from the kernel's
  BTF; the classic tracepoint remains for kernels without BTF. Per-program
  Ask and Block now act on Debian and Ubuntu with no extra privilege. Green
  on Debian, Ubuntu 24.04 and 26.04, Fedora and Arch: `f6` (the new
  `a-0052` scenario blocks, asks, allows and refuses `curl` by its path with
  `perf_event_open` refused) and `f4` (the hardened unit is not degraded
  anywhere and carries the kernel's exec path). Not run on kernels without
  BTF, so the fallback is untested.
- Option A, implemented first, never worked: the walk followed the wrong
  pointer and could only yield a basename. The notes that called its
  attribution verified were wrong; the `/proc` fallback answered.
- Two harness defects fixed on the way: `m3` skipped its per-program half
  where the capture was off, and `f4`'s `m6` ran the real core without the
  resolver's group, which since the answers socket fails closed left it
  without that socket.
- Open: a per-program rule matches the path as executed, so a symlink, a copy
  or a relative path escapes it (threat model, section 17). Whether to match
  a resolved identity needs its own ADR.
- 0.9.1 is the release candidate (0.9.0 was tagged 2026-12-09 and its draft
  is not to be published). A person trying remote access for an assistant
  found that it never worked: nothing started `ibexwall-mcp.service`, nothing
  restarted it when the certificate or keys changed, the certificate field
  read as the other computer's address, and `list_proposals` was always empty
  (the core names a client `<uid>/<name>`, the server compared the bare
  name). Fixed in the plugin's plan (it now enables, restarts and stops the
  unit), the package (the path watcher is enabled), the screen (the field
  text, and each step says when it is applied) and the server; `serde_json`
  is updated for RUSTSEC-2026-0649, -0650 and -0659. Verified: 875 Rust and
  205 UI tests, `f8` (it had not run since 0.8 and needed two harness fixes)
  and `f10` on Debian, `f10` on openSUSE, `f6` on Ubuntu 24.04 (one `c0` run
  lost its ssh connection, the known guest flake, and passed on the rerun),
  and a real connection to a server in another machine with its certificate
  verified. Also green: `f10` on all six distros and `desktop` on Fedora, Debian and openSUSE. `f10` caught a real defect on Ubuntu 24.04 (the removal left the `ibexwall-mcp.path` enable link), fixed by disabling the watcher with the monitor; the guest losing ssh and an Ubuntu mirror 404 were environmental and passed on the rerun.
  To publish: push, tag `v0.9.1`, review the draft, deploy the docs.
- 0.9 W1 is done (ADR-0053, accepted): two `cgroup_skb` programs count each
  packet per socket, the loader reads the totals every 10 s, the core keeps
  minute buckets for two days and hour buckets for 90, and the Apps screen
  shows 24 hour totals in each row and a chart of 15 minute steps in the
  details (five locales, tests for the formatter and the chart). New contract:
  `AppEntry.sent_24h/received_24h` and `GetAppTraffic`. The `t0` scenario of
  `f6` counts a 50 MiB download (within 0.2 percent) and 200 unconnected
  datagrams (exactly 25600 bytes) on every distro; the 5000 per second storm
  of `p0` still records every connection. Counting is lost for connections
  a program accepts, loopback and sockets opened before the monitor started.
- 0.9 W3 is done: openSUSE Leap 16 builds, installs, upgrades and removes the
  rpms (`f10`), runs the desktop suite and the monitor (`f6`, including the
  refused `perf_event_open` case). Real Leap findings fixed on the way: its
  SELinux is enforcing (NetworkManager D-Bus and private /tmp rules, module
  1.0.4), `rpm -Va` runs a shell per verify script (now `--noscripts`), the
  SCAP content is `ssg-opensuse-ds.xml`, the OpenSCAP package is
  `openscap-utils`, and `nmap` sits in the non-free repository, which the
  image disables (the harness reports it missing instead of scanning).
  The harness also gained zypper and a resolver query that needs no
  `resolvectl`. Not run on openSUSE: `f4`, `f3`, `f5`, `audit`, `snapshots`.
- 0.10.0 itself: `cargo deny check` failed on RUSTSEC-2026-0724 (zbus before
  6.9.0 stops reading the bus after one message with an unknown header field),
  so zbus is updated, and `f10` was rerun on all six distributions, `desktop`
  on Fedora and Debian, `dns-nm` on Fedora and openSUSE and `f3` on Fedora and
  Debian, the phases that talk D-Bus. All passed. A power cut stopped the
  matrix once; the phases it lost were rerun.
- Regression after both: `f6` on all six distros, `f4` and `desktop` and
  `f10` on the five older ones (one `d10` failure on Fedora was the block
  list download and passed on the rerun). Nothing else from the full matrix
  was rerun.
- Maintainer actions left: sign the local commits (they were made unsigned
  while the key was out of reach), push, deploy the docs and the site at the
  0.9 release, and the AUR and COPR accounts. The website needs nothing.
- At the 0.9 release: the firewall-and-apps guide in `ibexwall-docs` (five
  languages) still says Debian and Ubuntu cannot Ask or Block per program.
  That is true of 0.8.0 and changes when 0.9 ships.
- The websites are deployed: ibexwall.com gained the product-first pass
  (sticky glass chrome, hero chips and wash, a real-screens strip), article
  reading time, topics and related guides, the two-editions section,
  Amivuln, and the ten compliance pages; docs.ibexwall.com gained the four
  frameworks, the attest CLI and the corrected ANSSI sentence, five
  languages. Both verified over HTTP after deploy.
- Host and VM state, for the next session: the host ran out of memory and
  swap during the matrix (8 VirtualBox VMs plus QEMU), which broke guest
  I/O (journal, /usr/bin reads) and sshd on several VirtualBox machines.
  After `poweroff`/`startvm`, Fedora, Kubuntu and openSUSE now wait at their
  LUKS/GRUB passphrase (never recorded here; the machines had not rebooted
  since their original boot). Debian 13 and Argent ignore `controlvm reset`
  (guest wedged in D-state); EndeavourOS closes the ssh handshake; Flatcar
  is up. Kubuntu's disk also asks its LUKS passphrase. The maintainer needs
  to unlock or restart these.
- The 0.7.0-era notes below stand for context.

On `main` after 0.7.0 and unreleased:
folded sections and plugin state dots in the app, the missing exposed-ports
name, and checks that go on when one plugin is slow.

- M1 done: plugins are checked side by side. Verified: e2e tests and, on a
  Fedora 45 VM, reads after an apply and after an undo that answered with old
  findings before and new ones after; three full checks gave the same findings
  as one plugin at a time. A read after a change still waits its 10 s while a
  slow check runs.
- M2 done: the app names the plugins a run could not check; `ibexctl check`
  exits 1 again in that case (an unreleased regression found by f10).
- M3 done: scans from the app (antimalware, rootkit, OpenSCAP, open ports),
  started detached so the apply returns at once; the plugin says a scan is
  running, a second scan is refused, an undo stops it, and a scan that names
  no folder or profile keeps the chosen ones. Verified in the app on Fedora
  (KDE) and by real scans through the command line on Fedora, Ubuntu and
  EndeavourOS (nmap, rkhunter, ClamAV and YARA, each where installed).
  Two defects found and fixed on the way: net.exposure could not read its
  results (missing capability, broken since 0.7.0), and a scan that renamed
  the unit of a schedule silently changed the scheduled setup.
- Found while verifying the scans: with SELinux enforcing and the packaged
  module, systemd could not open a scan's report and the units still ended
  successfully, so the scans never ran (broken since 0.7.0). Fixed with policy
  rules for systemd, nmap's and ClamAV's domains, and a new f10 scenario that
  runs all four scans on the packaged system and requires the reports. A
  scenario that fails only where it must is still pending: two runs ended with
  the guest resetting on its own.
- The unexplained guest resets now have a kernel trace: a page fault and panic
  in the microcode code path (`ucode_cpu_info`) of the idle CPU, 316 s after
  boot, in the Fedora 45 guest under QEMU/KVM on the host's AMD. Nothing
  IbexWall related; investigation and possibly a kernel bug report pending
  (`~/.cache/ibexwall/vm/work-1795823627-1655316/serial.log`).
- Found on the Debian and Ubuntu desktops: AppArmor denied apt its
  signature checks inside the vulnerability check, so the apt findings never
  appeared; the profile now lets the plugin write what it owns in /tmp
  (private there). The Debian and Ubuntu cloud images ship AppArmor without
  its parser, so the f10 desktop phase had skipped them; it installs the
  parser first. Verified on both desktops with no denial left, and the matrix
  rerun is pending.
- Compatibility tested by hand on 2026-11-27 and documented in the public docs
  (five languages): the agent starts by itself at login on Fedora, Ubuntu and
  EndeavourOS (KDE) and Debian (GNOME); the core package works on openSUSE
  Leap 16.1 (desktop pending: the WebKitGTK dependency has another name
  there); on Calculate Linux the binaries run but there is no systemd;
  Flatcar has no GUI or package manager.
- Found while the maintainer used the installed apps, and fixed (2026-11-27
  night, all verified on the machines): the posture said "no firewall" on
  Debian (ufw runs without its service) and asked for an AppArmor that was
  installed but not enabled at boot; the Hardening screen offered changes a
  machine cannot apply (the eBPF compiler where the kernel ships it always
  on, /tmp where it is not a mount) and folded applied items away
  mid-selection; a restore point read "after"; the /tmp change did not say it
  needs a restart; the session agent died on every daemon restart (it now
  reconnects); and a package could ship a stale interface bundle (the stage
  now rebuilds it when the sources are newer). nmap and rootkit results were
  said missing because the open ports plugin could not read them.
- Found while exercising Ask on the desktops: the kernel verdict per program
  reads the path the exec tracepoint recorded, and Debian and Ubuntu keep
  that off (`kernel.perf_event_paranoid` 3 or 4), so per-program Ask and
  Block act on nothing there; the Apps screen and the guides now say so, and
  what still works. A fix inside the eBPF program is proposed for the next
  release (it changes how verdicts resolve). The integrated ask path on a
  real connection has no automated test (the f6 ask scenarios feed the loader
  directly or use a spike table); the scenario is pending. The f6 phase
  itself is green on Fedora (all nine scenarios).
- The compliance round from the maintainer: the report opens with the percent
  and a check when every control holds, each framework shows the flag of the
  body that publishes it, and each Baseline control links to the page that
  explains it (a `doc` field travels through the profile, the contract and
  the report). The Baseline is 24 controls the app can check and drive, with
  the two organizational ones moved to the frameworks that carry
  attestations, so it can reach 100%. `ibexctl compliance attest/exception`
  record the person's answer (root; the varlink methods had no caller).
- Checks: fmt, clippy, 853 Rust tests, schemas without drift, 195 UI tests,
  22 e2e, UI check, lint and locales.
- M4 started, with the published 0.7.0 on Debian 13.8 GNOME (ext4 root, no
  firewall manager, NetworkManager without resolved): signed packages install,
  no AppArmor denial seen, the five first-run steps work, the GNOME password
  prompt appears once and a cancel changes nothing, closing the window ends
  the app and it opens again. Not done: upgrade to 0.8, Ask prompt, tray,
  notifications, Secure DNS. btrfs with AppArmor stays unverified.
- openSUSE Leap 16.1 (not in this release): a dry run resolves the core, MCP
  and SELinux RPMs; the desktop one asks for `webkit2gtk4.1`, which has
  another name there. Nothing installed, nothing run.
- Calculate Linux 2.18 MATE (Gentoo based), read only: OpenRC 0.64.1 as PID 1,
  no systemd, no kernel BTF. systemd is a requirement, so IbexWall was not
  installed there.

The branch protection of `main`, left incomplete after two forced pushes on
2026-11-27, was restored the same day.

**0.7.0 published 2026-11-27** (latest release). Verified before
publishing: CI green on main; the 24-run release matrix on the release
commit (`f10` and `desktop` on five distros, `snapshots` on three,
`firewall-on`/`f5`/`audit` on two, `f3` on three, `dns-nm` on Fedora and
Arch); release checksums and signatures (16 and 17); upgrades in place on
the three maintainer VMs with history and audit chain kept, no refusal, the
app opened on each and its checks refreshed at start. Public docs deployed
with the NetworkManager guide and the pt-BR/es/fr/de translations. Over 0.6.0:

- Secure DNS on NetworkManager without systemd-resolved (ADR-0051); the app
  reports when applied DNS no longer fits the machine (v0.6.1 plan).
- The DNS failsafe works under SELinux; checks refresh at boot; the undo
  survives an uninstalled unit.
- The audit phase gained the VM scenarios for A-25/A-24, A-03, A-01 and
  A-29, which found and fixed two defects (kill-switch replies; module
  group with a file system mounted in the plugin's private view).
- AUR/COPR automation (`cargo xtask aur`); eleven dependency updates.

**Open:**

**Open:**

- AUR/COPR: `cargo xtask aur --version V` renders a binary `-bin` package
  from the signed release (verified with `makepkg` in an Arch VM, byte
  identical to the 0.6.0 packages); the COPR path builds the SRPM the way
  COPR does and rebuilds it under `mock` on Fedora 44 and 45, stamped with
  each chroot's own dist tag (verified with the packages installed and
  nothing left behind). Pushing to the AUR and creating the COPR project
  stay with the maintainer (accounts).
- Removing systemd-resolved while Secure DNS is applied leaves no name
  resolving, and the app shows an old result (since 0.1.0, seen on the
  EndeavourOS VM, undone there with `ibexctl rollback`). Fix proposed in
  `docs/plans/v0.6.1-dns-stack-changed.md`, not approved. The docs warn.
- Secure DNS needs systemd-resolved; NetworkManager without it is proposed
  for v0.7 (`docs/plans/v0.7-dns-networkmanager.md`), not approved. The
  EndeavourOS VM is back to NetworkManager alone, with Secure DNS undone.
- The Hardening screen can show stale findings right after "Undo" (the core
  re-runs the checks in the background and the app reads at once); reopening
  the screen shows the right state.
- AppArmor with a btrfs root was checked on one Ubuntu machine; Debian with
  btrfs is not verified.
- **Test VMs fail without a known cause** (2026-11-25/26): a kernel panic and
  a hang on Arch, a silent guest on Fedora and a silent reset on Debian, in
  about 4 of 70 runs. Three kernels and different tests point at the host
  (Ryzen 9 3900X, VirtualBox loaded next to KVM) more than at IbexWall,
  unproven. Panic console:
  `~/.cache/ibexwall/vm/work-1795658638/serial.log`.
- COPR and AUR publishing waits for the maintainer's accounts. Everything
  before publishing is automated now (2026-11-27): `cargo xtask aur` writes
  the AUR directory of a published release from its signed checksums, the
  repository carries COPR's "make srpm" method (`.copr/Makefile` and
  `packaging/rpm/srpm.sh`, which refuses a foreign key), and the VM phases
  `aur` (arch) and `copr` (fedora) verified both end to end on the 0.6.0
  release: makepkg install, diff against the release's packages, mock builds
  on Fedora 45 and 44 with the right dist tags, install, removal with no
  residue. A maintainer only reviews, pushes the AUR directory and points
  COPR at the repository. The rpm dist-tag debt is resolved for the
  repositories (COPR stamps each chroot's tag; the release's own RPMs keep
  the builder's `fc45`, explained in `packaging/README.md`).

F0 to F10 and F10b are delivered. The F10 acceptance items are verified:
package install, upgrade and remove with no residue across the five
distros, the smoke of the earlier phases against the installed packages,
the signed release pipeline with SBOM and provenance, five languages in
the app and the site, and the public site and docs on Cloudflare Pages.
GitHub CI is green on every job (fmt, lint, tests with cargo-deny,
docs, coverage, the UI checks, commit hygiene) plus Scorecard, and the
commit history is signed and verified.

The audit plan is fully closed:

- `docs/plans/F10c-audit-fixes.md`, from the 2026-11-06 validation pass.
  The review found five P0, fourteen P1 and twelve P2 issues. M1 (the five
  P0), M2 (the transaction engine), M3 (the P2 set) and M4 (the deep
  plugin, DNS and MCP audit) are done, and the three remaining items
  closed on 2026-11-07: two were already done in code (stale notes), and
  the third (bounded, regular-file-only reads; symlink-checked socket
  chmod; prune after rollback) landed with tests. Fuzz targets are
  deferred to after v1.0.

F11a (Compliance) was approved and is delivered; see
`docs/reports/F11a-report.md`.

F11b (Managed-mode) is complete: `docs/plans/F11b-managed-mode.md`.

Architecture decisions are recorded internally, outside this repository;
the public plans and reports are self-contained without them.

Phases, newest first (report, plan):

- **F11a, compliance** (2026-11-06, `docs/reports/F11a-report.md`). The
  Compliance section: six shipped profiles (Baseline, LGPD, CMN 4.893/5.274,
  NIST 800-53 r5, NIST 800-171 r3, ISO 27001:2022 theme 8), the evaluator
  with six control states and attestations/exceptions, the CLI, the UI
  screen and two read-only MCP tools, the device-signed JSON/CSV/OSCAL
  export, and the `--phase f11a` run green on all five distros. The run
  also fixed a sysctl-plan bug that would have made the recommended preset
  fail on any kernel with `bpf_jit_harden` locked down.- **F11a, compliance** (2026-11-06, `docs/reports/F11a-report.md`). The
  Compliance section: six shipped profiles (Baseline, LGPD, CMN 4.893/5.274,
  NIST 800-53 r5, NIST 800-171 r3, ISO 27001:2022 theme 8), the evaluator
  with six control states and attestations/exceptions, the CLI, the UI
  screen and two read-only MCP tools, the device-signed JSON/CSV/OSCAL
  export, and the `--phase f11a` run green on all five distros. The run
  also fixed a sysctl-plan bug that would have made the recommended preset
  fail on any kernel with `bpf_jit_harden` locked down.
- **F11b, managed-mode contracts** (2026-11-07, in flight,
  `docs/plans/F11b-managed-mode.md`). M1-M6 done; `--phase f11b`
  green on fedora, ubuntu-24.04, ubuntu-26.04, debian and arch.
  policy bundle verification (JCS + ed25519 against trust anchors,
  expiry and anti-rollback), the `com.ibexwall.Policy` varlink
  interface (ApplyBundle writes the org layer; GetEffective;
  BuildReport assembles the spec report; UseBreakGlass verifies a
  signed break-glass code), `ibexctl policy apply-bundle`, the
  Organisation screen (five languages, shows locks and transparency),
  and the `--phase f11b` xtask harness. A test VM run on all five
  distros is pending.
- **F10b, assistant connection, detection, hardening** (2026-11-05,
  `docs/plans/F10b-assistant-detection-hardening.md`). The Assistant
  connect flow, the `system.assistant` plugin owning `mcp.toml`, token
  management, OpenSCAP, rkhunter and chkrootkit, local exposure, and the
  Hardening catalog in the app.
- **F10, packaging, release, docs, site** (`docs/plans/F10-packaging-release.md`).
  M1 to M9: maintainability, the multicall plugin binary, a unit per
  plugin, RPM/DEB/Arch packages with `ibexwalld --cleanup`, AppArmor
  enforcing on Ubuntu and an SELinux module on Fedora, `cargo xtask
  release` with signing, SBOM and provenance plus `verify-release` and
  `repro` (192 files identical), five languages, the website, docs and
  plugin-index repositories, the five-distro smoke, and the release
  checklist (`docs/release-checklist.md`).
- **F9, VPN and endpoint, accepted 2026-11-04** (`docs/reports/F9-report.md`,
  `docs/archive/plans/F9-vpn-and-endpoint.md`). `endpoint.isolate`,
  `net.vpn` (WireGuard through NetworkManager and a kill switch),
  `endpoint.persistence`, `endpoint.integrity`, `endpoint.av`; OpenVPN
  import (a documented subset, `docs/openvpn-subset.md`). `--phase f9`
  green on five distros, kill-switch leak proof included. Open:
  scan-folder discovery and a file watcher.
- **F8, AI assistant (MCP)** (`docs/reports/F8-report.md`,
  `docs/plans/F8-assistant-mcp.md`). `ibexwall-mcp` over stdio with nine
  read-only tools, the proposal queue, `ListAudit`, `ibexctl proposals`
  and `ibexctl mcp config`, the hash-chained call log, the polkit rule
  and the `ibexwall-assistants` group. `--phase f8` green on five
  distros with an injection corpus. Open: OAuth (a user-defined token
  shipped instead).
- **F7, hardening and system plugins** (`docs/reports/F7-report.md`,
  `docs/plans/F7-hardening-and-system.md`). Sixteen plugins at the time;
  `--phase f7` green on five distros. Open: pending firmware and HSI, a
  plugin monitor interface, GNOME user lock settings, telemetry control,
  OSV lookup.
- **F6, per-app enforcement and Ask mode** (`docs/reports/F6-report.md`,
  `docs/plans/F6-app-enforcement.md`). Block over TCP, UDP, QUIC and
  IPv6 for the target only, Ask held until answered, fail open;
  `--phase f6` green on five distros.
- **F5, inbound firewall, accepted 2026-11-04** (`docs/reports/F5-report.md`,
  `docs/archive/plans/F5-inbound-firewall.md`). firewalld, ufw and pure
  nftables adapters, Docker coexistence, byte-exact rollback. Open:
  profiles per connection, rich-rule editing, ufw app profiles.
- **F4, apps and traffic** (accepted; `docs/reports/F4-report.md`).
- **F3, secure DNS** (`docs/reports/F3-report.md`). Own servers, a
  secondary and split DNS, DoH endpoints, browser policies, captive
  portal, counters and latency evidence. Leftovers: DNS backends B2 to
  B4, IPv6 presets, a DNSSEC decision, the TUI DNS view.
- **F2, posture and UI** and **F1, core and CLI** (accepted).

## What exists

- Cargo workspace with the 13 crates plus xtask and the plugin set
  (net, system, endpoint, apps, device, privacy and vuln categories);
  workspace-wide `forbid(unsafe_code)` outside the designated eBPF and
  nfqueue crates, edition 2024, MSRV 1.96, toolchain pinned to 1.98.1.
- `ibexwall-proto` with the full contract surface, typed `Op` set,
  plugin manifest and policy bundle validation, canonical names,
  deterministic schema export; `spec/` holds 49 generated files and
  `cargo xtask schemas --check` enforces zero drift.
- 705 Rust tests, 119 UI tests; clippy and fmt clean;
  cargo-deny clean (pinned to 0.20.2 in CI; newer versions reject the
  config's version fields).
- VM harness: `cargo xtask vm-test --distro fedora|ubuntu-24.04|
  ubuntu-26.04|debian|arch --phase f0..f11a`, cloud-init NoCloud seed,
  checksum-verified image cache.
- GitHub CI: fmt, clippy, nextest with cargo-deny, rustdoc, coverage,
  the UI checks, DCO plus Conventional Commits, Scorecard, the release
  workflow; actions pinned by SHA, zero default permissions. The GTK and
  WebKit system libraries are installed in every job that builds the
  workspace. No VM jobs (no nested KVM on hosted runners); the VM matrix
  stays the local verification path.
- Packaging: RPM, DEB and Arch packages, `ibexwall-apparmor` and
  `ibexwall-selinux`, tmpfiles and sysusers, polkit rules, the release
  checklist. `cargo xtask release`, `verify-release`, `repro` and
  `releasekey`.
- The app, agent, tray, catalog and manifests in en, pt-BR, es, fr and
  de (`docs/translating.md`, `scripts/check-locales.mjs`).
- The site (ibexwall.com), the docs (docs.ibexwall.com), the plugin
  index and the compliance profiles (github.com/nubian-ibex/
  ibexwall-profiles), public, deployed on Cloudflare Pages;
  `security@ibexwall.com` through Email Routing.

## Deviations and notes

- Fedora cloud image and checksum names are discovered from the
  directory listing (names vary per respin); mirrors:
  dl.fedoraproject.org then mirrors.kernel.org. First run downloads
  ~557 MB.
- Host tools installed for VM testing (user-approved): `qemu-img`,
  `genisoimage`. Nothing else touches the dev host.
- `deny.toml` ignores RUSTSEC-2024-0370 (unmaintained, inherited from
  the GTK stack) and cargo-audit reports RUSTSEC-2024-0429 (glib
  unsound, no known exploit); both are tracked for removal.
- `fuzz/` and `profiles/` hold READMEs only; the fuzz README promises
  targets and a nightly job that do not exist yet, and the usage
  profiles live in code (both noted in the F10c plan).

## Pending / next

0. Release `v0.1.0` is published (deb, rpm and Arch packages, tarball,
   eBPF object, SBOM, provenance). Installed from the release on Fedora
   45 and Ubuntu 26.10 (KDE): daemon, 32 plugins, no SELinux or AppArmor
   denials, `audit verify` valid. The install test found and fixed a
   fresh-install bug (audit verify reported a broken chain). Open: the
   rpm carries the builder's dist tag (`fc45`); the packages are not in
   `SHA256SUMS` (attested instead); the resolver log line "answers
   channel unavailable: Permission denied" is not investigated.
0b. v0.1.1 fixes the desktop findings (password prompts, the resolver
   socket, sidebar, Organisation, fresh audit chain); draft release,
   waiting for the manual check in the app.
1. The maintainer's call on `docs/plans/F10c-audit-fixes.md`, then its
   M1 (P0) and M2 (transaction engine) before any v1.0 tag; M3 and M4
   (the rest of the audit, fuzz decision) after.
2. External, with the maintainer: the official release key
   (`packaging/release.pub` plus the `RELEASE_SIGNING_KEY` secret),
   COPR/PPA/OBS/AUR accounts to publish the packages, the from-source
   package builds on a builder with `bpf-linker`, and the manual runs on
   EndeavourOS and with real assistant clients. Omarchy (Arch) is
   validated: the Arch package built from the staged tree via makepkg,
   installed, and the checks ran against the real system. The run found
   and fixed a real bug: the manifest `default_enabled` flag was never
   honored, so a fresh install enabled no plugins and the first run
   measured nothing.
3. Translations: the docs guides are English so far (the generated
   reference, including plugins, is in all five); on the site, articles
   are complete in en and es and partial in pt-BR, fr and de with an
   English fallback that says so.
4. Cloudflare Pages git integration for preview deploys (production
   deploys are manual `wrangler pages deploy`).
5. CI VM jobs on a KVM-capable runner.
6. `ibexwall-proto` and `ibexwall-sdk` on crates.io when the contracts
   stabilize.

History of F0 to F3: `docs/archive/STATUS-history-F0-F3.md`.
