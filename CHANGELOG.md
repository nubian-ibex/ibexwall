<!-- SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Changelog

Versions follow [Semantic Versioning](https://semver.org). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## 0.10.0 - 2026-12-27

### Added

- The System security screen says why a check fails and offers the fix. A
  failing check shows the finding behind it, the open findings are ordered
  by severity with filters, and a finding whose plugin carries a fix opens
  the usual review panel (nothing is applied without it). A finding can now
  carry that fix (`Remediation.patch`, ADR-0054); the sysctl, mounts,
  coredump, updates and firmware plugins set it.
- The Compliance screen acts. The first framework opens by itself, a control
  opens to its checks and the findings behind them, one button queues every
  fix the unmet controls offer in a single review, and a control that needs
  a person can be attested or excepted with an owner, a reason and an end
  date.
- A check that is skipped says why. `system.updates` (on a distribution with
  no upgrader it knows) and `vuln.cves` (openSUSE, and Arch without
  `arch-audit`) used to answer "not applicable" and read like a pass; each
  now adds a note naming the distribution, with the install command where
  there is one.
- Standing rules for programs need the password: setting the default for
  every program, or answering a prompt with "always", now needs the new
  `apps.policy` action.

### Changed

- The mcp and desktop packages have their own install and removal scripts in
  rpm, deb and pacman, and an upgrade restarts the resolver and the monitor.
- The `distros` list in the plugin manifests names openSUSE for every plugin
  whose tests pass there, and a test keeps the lists to the systems the
  project tests on.
- The warning for turning off unprivileged user namespaces also names the
  systemd services that need them (`colord`, `upower`), in the catalog, the
  plugin and the docs, in five languages.

### Fixed

- openSUSE Leap 16 keeps the distribution's own configuration under
  `/usr/etc` and creates the `/etc` file only when somebody edits it.
  `system.ssh` found no sshd and refused every plan, `net.nts` saw no chrony
  configuration, and the passwordless sudo, password age and sudo logging
  checks saw no `sudoers` or `login.defs`. They now read the `/usr/etc` file
  when there is none in `/etc`.
- The open-ports scan of `net.exposure` left an empty report on openSUSE,
  where nmap runs in an SELinux domain that cannot write a descriptor it
  inherits; its output now goes through a pipe.
- `net.dns` did not see a running dnscrypt-proxy whose configuration only
  root can read (openSUSE), and would have offered to replace DNS that was
  already encrypted.
- `net.dns` can no longer write to `/usr/bin` or `/usr/sbin`.
- A program blocked in Apps and network stays blocked: through 20000 execs of
  other programs, in a child it forks, and when it is run as `/bin/curl`
  instead of `/usr/bin/curl`. A program that was already running when the
  monitor started is known at once.
- Ask no longer disturbs a socket that carries its own packet mark (a VPN
  client's bypass, a container runtime), and an answer is no longer given to
  another process that drew the same flow id.
- The monitor tells the core when it refuses a policy, one rule it cannot
  hold no longer drops the whole policy, an IPv4 address in IPv6 form is one
  address, and a failed traffic chunk is the only one sent again.
- `system.openscap` could not plan or read its report on Fedora 45, where the
  data stream is 22 MB and the report 15 MB.
- `vuln.cves` no longer counts updates held back on apt as a patched machine,
  and its read-only check no longer has write access to apt and pacman state.
- A change that could not be snapshotted is closed instead of retried at
  every start, and one that could not be recorded after it was applied is
  undone at once.
- An unreadable audit log is an error instead of an empty list, the tables
  that grew without a bound now have one, and running the checks no longer
  adds a row to the audit chain.
- The monitor choice is written before the unit is switched, so an upgrade
  cannot undo it.

### Security

- Exporting the state or the compliance report needs the export action, not
  read, which the assistants group holds.
- An `org.toml` that does not parse locks every setting, instead of none.
- Every child process the core starts has a deadline, so a hung command can
  no longer hold the rollback that would undo a change that cut the network.
- The packet queue drops anything not sent by the kernel, and a plugin reads
  regular files only (a link to `/dev/zero` hung `system.ssh`, and a link to
  any file made its lock-out guard believe a key existed).
- zbus is updated to 6.9.0 for RUSTSEC-2026-0724: before it, one D-Bus
  message with an unknown header field cut the daemon, the MCP server or
  the desktop agent off from the bus.

## 0.9.1 - 2026-12-09

### Fixed

- Remote access for AI assistants works. Turning it on now starts the
  server, turning it off stops it, and a new certificate or key restarts it,
  so the old ones stop being valid. Before, the port stayed closed and
  nothing picked up a change.
- The certificate field says it needs this computer's own address; reading
  it as the other computer's address made certificates that could never
  match.
- Each step of the Connect an AI screen says when it is applied, instead of
  keeping its button and its hint.
- An assistant sees its own proposals in `list_proposals`; it always got an
  empty list.

## 0.9.0 - 2026-12-02

### Added

- The Apps and network screen shows how much each program sent and received
  in the last 24 hours, in its row and as a chart of 15 minute steps in the
  details panel. The kernel counts the bytes of each connection, headers
  included, as a network counter does; only totals are kept (by the minute for
  two days, by the hour for 90 days), never what was sent.
  `ibexctl apps list --json` carries them as `sent_24h` and `received_24h`.
- openSUSE Leap 16 is supported: the packages build, install, upgrade and
  remove there, the desktop package installs, the SELinux module holds, and
  the connection monitor works. Leap keeps `nmap` in its non-free repository,
  which is off by default; without it the exposure scan says nmap is missing.

### Changed

- A datagram socket that never connects now counts as a connection at its
  first send, so programs that only use such sockets appear on the Apps
  screen.
- The integrity check verifies rpm packages without their verify scripts,
  which on openSUSE each run a shell.

### Fixed

- Ask and Block for a program by name work on Debian and Ubuntu. The program
  each connection came from is now recorded in a way their
  `kernel.perf_event_paranoid` setting does not refuse, with no extra
  privilege for the monitor.

### Known limits

- A per-program rule matches the path the program was started with: a symlink,
  a copy or a relative path gets the default. The threat model lists what
  escapes a rule.

## 0.8.0 - 2026-11-28

### Added

- Compliance profiles for BSI IT-Grundschutz (Compendium 2022), ANSSI
  BP-028 v2.0, GDPR article 32 and NSA/CISA guidance.
- Every control of the Baseline is automated and links to the page that
  explains it; the organizational ones stay in the frameworks that carry
  attestations. The screen says so when every control that applies holds.
- `ibexctl compliance attest` and `compliance exception` record, with the
  owner, statement or reason and an expiry, the person's answer for the
  controls that need one (root; the controls live in the frameworks that
  carry attestations).
- Desktop app: scan now or on a schedule for the antimalware, rootkit,
  OpenSCAP and open ports plugins. A scan no longer holds the change until it
  ends: it runs on, the plugin says so, and undoing it stops it. A scan that
  names no folder (antimalware) or profile (OpenSCAP) keeps the ones chosen
  before. On Fedora, missing OpenSCAP content comes with the command that
  installs it.
- Desktop app: the sidebar keeps every screen and shows a small dot with
  each plugin's state; Hardening, posture and firewall fold away what is
  already in place, so the screens open on what still needs attention.

### Fixed

- Compliance: five checks the profiles named were never reported (the
  hardening catalog state, the antivirus signature check, pending and
  automatic updates, and the firmware level), so their controls stayed
  "not assessed" on every machine and no report could be complete. The
  hardening catalog now reports whether its recommended items are in place,
  without weighing on the score, the antivirus says so once its database is
  in place, and the profiles name the checks that measure updates and
  firmware.
- Compliance: the CMN 4.893 notes count eight automated items and six that
  need a person, as the profile does.
- The system posture no longer says "no firewall is running" on Debian, where
  ufw runs without its service, and names an AppArmor that is installed but
  not enabled at boot, instead of asking for the package again.
- The Hardening screen no longer offers a change for a setting this machine
  cannot apply at all (running programs from /tmp where /tmp is not a mount,
  or the eBPF compiler where the kernel ships it always on), and no longer
  folds away what a person applies while the screen is open.
- A restore point reads "undoes the changes made after it", not "after".
- The session agent reconnects on its own after the daemon restarts or
  crashes. It used to exit and hit the restart limit, leaving the session
  without notifications until the next login.
- The Hardening screen says when the /tmp setting takes effect at the next
  restart, instead of leaving it looking not applied.
- Ask mode wakes up for an app on its first connection: a mode set for an app
  the monitor had never seen stayed inert, and nothing said so.
- The "what is missing" cards follow an installation: when the package
  database changes, the plugins that asked for a program are checked again,
  no manual "Check now" needed. The antimalware card now offers the install
  command like the others.
- Apps and network: when the monitor runs limited (Debian and Ubuntu keep the
  kernel from recording program starts), the screen says that per-program Ask
  and Block cannot act, instead of applying a rule that does nothing.
- Packaging: the desktop bundle is rebuilt when the interface sources are
  newer than it, so a package cannot carry screens older than its code.
- The vulnerability check works under AppArmor: apt could not write its own
  signature checks in /tmp, so its findings never appeared on Debian and
  Ubuntu.
- The open ports scan shows its results: the plugin could not enter the state
  directory where nmap's output is, so the scan ran and nothing appeared. It
  now holds `CAP_DAC_READ_SEARCH`, as the other scan plugins do.
- "Check now" no longer fails as a whole when one plugin is slow: the rest
  are still checked, the command line says which plugin could not be
  checked, and a check now waits up to five minutes per plugin (a full
  package-verification takes about a minute).
- Desktop app: the overview card named the exposed-services check by its
  internal key, which no language had translated.
- The screens follow a change or an undo while a slow check runs: plugins are
  checked side by side, so a slow one delays only itself. The fix announced in
  0.7.0 still waited behind slow checks.
- `ibexwalld --version`, `--help` or a mistyped option no longer start a second
  daemon that takes over the socket of the running service: they print, or are
  refused.
- Turning a protection on, by hand or by importing settings, checks it at
  once, so the first run also lists what the new ones need.
- The session agent now starts at login, on any desktop with XDG autostart:
  nothing started it before, so its notifications and the captive portal
  watch never ran. It also starts where user namespaces are turned off.
  A persistence baseline accepted earlier reports the new autostart entry once.
- Desktop app: names the protections a check could not reach, instead of
  showing their old results without a word.
- `ibexctl check` exits with 1 again when a plugin could not be checked, one
  refused for its signature included; since the change that lets the other
  checks go on, it exited as if all had been checked.

## 0.7.0 (2026-11-27)

### Added

- Secure DNS on machines where NetworkManager writes `/etc/resolv.conf` and
  systemd-resolved is not used (ADR-0051): IbexWall adds its own file in
  `/etc/NetworkManager/conf.d` and removes it on undo, failure or uninstall.
  `dns=dnsmasq`, `rc-manager=unmanaged`, a static `resolv.conf` and another
  global DNS setting are refused with the reason.

### Fixed

- The kill switch kept containers, VMs and hotspot clients from reaching
  even the hosts on the allow list: the replies to an accepted flow were
  dropped, because the forward chain had no rule for established
  connections.
- Blocking a module group was allowed while one of its file systems was
  mounted under `/home` or `/tmp`, which the plugin's own sandbox cannot
  see; the refusal now reads the host's mount table, like the rest of the
  checks.
- Secure DNS: when the computer stops using the DNS setup the changes were
  made for, the app says lookups may be blocked and points to the undo,
  instead of showing the last result or "cannot be checked".
- Undoing a change no longer fails for good because a service it restarted
  has been uninstalled.
- Checks run again when the service starts, once the machine has booted, so a
  result from before a reboot is no longer shown as current.
- Findings and posture read right after a change (an Undo, for example) now
  wait for the new checks instead of showing the old ones.
- The DNS failsafe works with SELinux: it runs from its own binary in a
  permissive domain of its own (ibexwall-selinux), so restoring the person's
  DNS is never blocked by policy.

## 0.6.0 (2026-11-26)

### Added

- System snapshots (ADR-0050), off by default: where snapper has a `root`
  configuration, IbexWall takes a snapshot before a change marked with risk
  and another after it. If the first one fails, nothing is changed and the
  reason is shown. Turn it on in Settings or with `ibexctl snapshots on`;
  History shows the snapshot numbers. IbexWall never configures snapper,
  deletes a snapshot or restores one.
- Desktop app: where Secure DNS cannot manage the machine's DNS setup (for
  example NetworkManager without systemd-resolved), the screen says so before
  anything is chosen, points to the guide and offers to check again.

### Fixed

- Packages: removing IbexWall on Debian and Ubuntu no longer logs an
  AppArmor refusal.
- Desktop app: the window no longer stays white in VMware and VirtualBox
  guests with an X11 session.

## 0.5.1 (2026-11-26)

### Added

- Desktop app: a "Settings file" section in Settings saves IbexWall's own
  settings to a file in your home folder, and imports one after showing what
  it would change.

### Fixed

- Desktop app: the History screen failed to load, and restore points could
  not be used from it, since 0.4.0: the window was never allowed to call the
  restore point commands.
- Importing a state file: the dry run now lists every setting that differs,
  including profile settings and settings the file would remove, and
  `ibexctl import` counts them correctly and names the locked ones. A setting
  the organization locks keeps the value this machine has.
- Packages: no more AppArmor refusal while installing on Debian and Ubuntu
  (the daemon briefly started unconfined), and no SELinux refusal while
  removing on Fedora.

## 0.5.0 (2026-11-26)

### Added

- The portable state file (ADR-0049, approved): `ibexctl export [FILE]`
  writes one readable JSON with the settings layers, which plugins are
  enabled, the restore point names and a digest that catches edits.
  `ibexctl import FILE` shows a dry run first (what differs, what the
  organization keeps locked), writes the layers and plugin states, and
  never changes the machine: the person then reviews and applies as
  usual. The organization layer and its locks are refused in the file.

### Fixed

- Ask mode with thousands of connections waiting at once could let some of
  them out unasked, even with the fallback set to block: the table that
  remembers who is being asked was smaller than the range of connection ids,
  and dropped the oldest entry. It now covers the whole range.

## 0.4.1 (2026-11-20)

### Fixed

- After a change was applied, kept or undone, the screen could still show it
  as pending: the stored findings of the affected plugin were refreshed only
  by the next explicit check. Apply, Confirm, Rollback, the automatic
  timeout and a restore now re-check the plugin, so Hardening (and every
  other screen) reflects the machine right away.

## 0.4.0 (2026-11-20)

### Added

- Restore points (ADR-0048): name the state now, and later undo every change
  IbexWall committed after it, newest first. `ibexctl restore-point
  create|list|go`, and a card on History in the app. A failure part-way stops
  and names the transaction; a retry repeats only what is still in place. The
  undo set follows insertion order, because several changes can land in the
  same second.

### Changed

- argon2 0.6 and jsdom 31, major bumps the maintainer accepted.

## 0.3.0 (2026-11-20)

### Changed

- The app queues changes in one place. A bar at the bottom of the window
  shows how many are ready ("3 changes ready") with Discard and "Review and
  apply"; the review opens in a panel with three numbered steps, Review,
  Apply and Keep, replacing the Simulate, Apply and Confirm buttons that each
  screen had. Hardening and Secure DNS add what you choose to the bar; the
  Firewall, Apps, Plugins and Assistant open the panel from their own action.
- Secure DNS is split into tabs (Provider, Block lists, Protection, Own
  servers), with a dot on a tab that holds a change.
- The sidebar shows the version, every screen uses the same width, and the
  window opens at 700 px so it fits an 800 px screen.

## 0.2.1 (2026-11-18)

### Fixed

- `system.mounts` judges `/dev/shm` and `/tmp` from the host mount table,
  not from its own namespace (a VM check showed it was wrong).
- With the Ask fallback set to block, a burst of new flows that filled the
  Ask queue no longer leaves unasked: a full queue follows the fallback
  (ADR-0047, proposed). The queue holds 4096 packets instead of 1024.
- The daemon starts when one configuration file is unreadable, such as a
  truncated `org.toml`: the file is ignored, reported as degraded in
  `ibexctl status`, and left for you to fix.

### Changed

- `system.ssh` has a `confirm_keys` setting: where AppArmor hides `~/.ssh`
  from the plugin (Ubuntu, Debian), check by hand, then plan with
  `confirm_keys=true`.
- UI toolchain updates (vite, typescript-eslint, playwright, lucide).

## 0.2.0 (2026-11-13)

### Added

- Turn a running ufw or firewalld off from the Firewall switch; undoing it
  turns it back on.

- Turn on the firewall the distribution installed when it is off (ufw on
  Ubuntu, a disabled firewalld): "Turn on the firewall" on the Firewall
  screen, or `ibexctl plan net.firewall --set enable_manager=true`. The
  services listening now stay reachable, so an SSH session survives, and
  the change can be kept or undone like any other (ADR-0046).
- The Overview lists what the protections that are on need and do not
  find, with the command that installs it on this distribution.
- A first-run welcome: how the password prompt works, a first check, the
  recommended protections to turn on with one password, what is missing,
  and the entry for a computer an organisation manages. Settings can
  open it again.
- An `ibexwall-admins` group, empty by default: its members change
  IbexWall without a password.
- Apps and network shows each program's icon and name from its desktop
  entry (flatpak, snap, desktop and plain programs), with the path of its
  binary under the name.
- A catalog of assistants to connect, as cards: Claude Code, OpenCode,
  VS Code, and now Cursor and Gemini CLI (`ibexctl mcp config cursor`,
  `gemini-cli`). The network form is not offered for Gemini CLI.

- The connection monitor runs after the install, and Apps and network
  has a button to turn it on or off (`ibexctl apps monitor on|off`). A
  recorded "off" is kept across upgrades and reinstalls.

### Fixed

- The Firewall switch shows what the firewall is doing now, not whether the
  plugin is on. Port, service and profile controls appear only while the
  firewall is on, and asking for a change turns the plugin on by itself.
- The screen reads the firewall again after a change is applied, kept or
  undone, so an allowed port shows up in the list.
- The change flow says what each button does: "Apply" only shows what would
  change, "Confirm" carries it out.

- Allowing a port did nothing on Fedora Workstation, whose firewall zone
  already allows 1025-65535: firewalld refused to add the port, the check
  did not find it listed and the change was undone without a word. The
  plan now says the port is already allowed and by which rule.
- A plugin's own refusal reaches the app with its reason instead of a
  transport error, and `ibexctl` prints that reason after the error name.
- Block lists did nothing in a packaged install: the resolver could not
  write them. They live in `/var/lib/ibexwall-dns` now.
- The DNS screen showed the defaults after a change; it shows what is
  applied (the choice is kept beside the resolver's settings).
- Changing the DNS provider or block list after the first time was written
  and ignored: the running resolver was never restarted. It is restarted
  once per change, and a few changes close together no longer trip its
  start limit.
- The Firewall screen says, in your language, when a port is already
  allowed by a range or when the firewall must be turned on first.
- Rollbacks no longer run on the daemon's async threads, which could stall
  its watchdog.
- Removing the packages with several DNS changes applied left two of them
  undone: the rollbacks tripped the resolver's start limit, and the removal
  tried to start the resolver it was removing. A rollback now clears the
  start limit, and a removal leaves IbexWall's own services stopped.
- The daemon's watchdog is three minutes instead of 30 seconds: a machine
  short of CPU, or a paused VM, had the healthy daemon killed.
- Rolling back a change that started firewalld failed on the reload.
- A rollback that had turned ufw on left it on.
- Removing the packages left the monitor's link behind, and a monitor
  still running could start the daemon again during the removal.
- Ctrl-C on `ibexctl apply` or `rollback` no longer leaves the transaction
  stuck in `applying`: a call keeps running after its client hangs up, and
  only the wait for the password dialog is cancelled.
- Apply and policy changes are refused when the audit log cannot record
  them, and a late Confirm (after the deadline) is refused.
- After a crash, a rollback that failed is no longer replayed over a newer
  change, and recovery undoes in newest-first order. The snapshot sweep no
  longer deletes snapshots when its query fails.
- A proposal whose apply fails goes back to pending; the proposal quota
  counts per user, and the API closes idle connections, caps connections per
  user and rejects oversized requests.
- The resolver answers socket stays closed when its group is missing.
- Turning a firewall on keeps every exposed TCP listener and the sshd port,
  and fails on invalid extra input. Removing the live SSH port or service, or
  switching to the travel profile, is refused unless `confirm_ssh_cut=true`.
  Blocking `network-filesystems`, `rare-filesystems` or `bluetooth` is refused
  while something uses them, unless `confirm_in_use=true`.
- A rollback keeps a symlinked file a symlink, and a unit it created is
  disabled again. The privileged helper never gets `/` or `/run` as writable.
- No more false High finding for `/etc/shadow` permissions on Debian, Ubuntu
  and Fedora; fewer false positives in the integrity check; the antivirus scan
  unit starts on machines with YARA only.
- SSH: turning passwords off is refused without a usable key and also turns
  off keyboard-interactive login; the checks ignore case, follow include
  globs, and `verify` confirms the setting took effect.
- The VPN kill switch also blocks forwarded traffic from containers and
  hotspots, and its DHCP rule is narrower. A hostname endpoint names the
  profile in the error.
- The `/tmp` and `/dev/shm` mount verdicts come from the host mount table,
  and show not assessed when it cannot be read.
- Posture flags only a passwordless `ALL` sudo grant and follows includes; an
  Info note lists plain time sources next to NTS ones.
- The connection monitor loader keeps the rules in force and reconnects when
  the core restarts, and exits loudly on a fatal Ask queue error. Package
  queries have a timeout and run off the Ask thread. The kernel's exec path
  wins over `/proc/<pid>/exe`.
- MCP: `explain_finding` hides findings of denied plugins; concurrent MCP
  clients keep one audit chain.
- DNS: CNAME-cloaked trackers are blocked, downloaded-list allow entries can
  no longer unblock the DoH canary, and a corrupt `resolver.json` keeps
  enforcement on after a failure. Binary-change alerts are no longer masked
  by unrelated package updates. The agent exits when the core drops.
- The admins polkit rule applies only to local, active sessions. Upgrading
  from 0.1.1 no longer turns the monitor on if it was off. A purge keeps
  snapshots and `state.db` when the removal cleanup failed.
- Release checksums and signatures now cover the deb, rpm and Arch packages.
- The keep countdown follows the real deadline and shows "undone" at zero;
  Keep and Undo no longer fire twice on a double click; a partial hardening
  undo can be retried; the prompt window stays open when the core is
  unreachable and has its own narrow Tauri capability.

## 0.1.1 (2026-11-09)

Makes the desktop app usable by a person who is not root. Found by
installing 0.1.0 from the release on Fedora 45 and Ubuntu 26.10 with KDE.

### Fixed

- Changes from the desktop app or `ibexctl` (turning a plugin on, the
  firewall, DNS, undoing a change) were refused for every user but root,
  with no password prompt. They now ask for the password through the
  desktop's authentication dialog (ADR-0045). `ibexctl` asks on a
  terminal; `--no-ask-password` turns that off. The MCP server never asks.
- Buttons that failed said nothing; the app now shows why a change did
  not happen, and that it waits while the password dialog is open.
- The monitor never received the secure resolver's answers in a packaged
  install (a permission on its socket's directory). The socket moved to
  `/run/ibexwall/answers.sock` and only the resolver may write to it;
  before, any local user could.
- `ibexctl audit verify` called the audit chain broken on a fresh install.
- The sidebar scrolled away with the page, and its "Protection active"
  line never changed. Only the content scrolls now, and the line reports
  the service.
- The Organisation screen showed message ids instead of text, was in the
  menu of every machine and could not load for a person. It now appears
  only when an organisation manages the machine, with an explanation in
  Settings.

### Added

- `allowInteractiveAuthentication` on the methods that change the
  machine, and the `AuthenticationRequired` error (additive API change).
- `managed` in `com.ibexwall.Policy.GetEffective`, which now needs only
  the read permission.
- A test phase that runs IbexWall as a person instead of root, on the
  five distributions.

## 0.1.0 (2026-11-08)

The first release, with deb, rpm and Arch packages.

The delivered work, each tested on Fedora, Ubuntu, Debian and Arch:

- the daemon, CLI, terminal UI and desktop app;
- firewall and per-program network control (eBPF), secure DNS, system posture,
  updates, accounts and hardening;
- endpoint plugins for VPN, isolation, persistence, integrity and antivirus;
- an MCP server for AI assistants that can read and suggest, never apply;
- 32 official plugins, one signed multicall binary, each in its own sandbox;
- an SELinux module and AppArmor profiles;
- RPM, DEB and Arch packages with clean install, upgrade, removal and purge;
- signed artifacts, an SBOM, a provenance statement and reproducible builds;
- the website (ibexwall.com), the documentation (docs.ibexwall.com) and the
  plugin index, in English, Portuguese, Spanish, French and German.

See `docs/release-checklist.md` for what version 1.0 still requires.
