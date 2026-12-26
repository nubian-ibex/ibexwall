#!/bin/sh
# SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The install, upgrade and removal steps every package format runs, written
# once. Each format's own script (rpm scriptlets, debian maintainer scripts,
# pacman's .install) calls these functions. POSIX sh.
#
#   post_install    users, tmpfiles, and the sockets switched on and started
#   post_upgrade    the same, then the running parts restarted on the new files
#   pre_remove      on a removal (not an upgrade): undo what IbexWall changed
#                   on the machine, take the scanners' reports that belong to
#                   no package, then stop and disable its units
#   post_remove     the unit files are gone: tell systemd
#
# The mcp and desktop packages own units the core package's scripts cannot
# reach (they are not on the machine yet when those run), so each has its own:
#
#   mcp_post_install, mcp_post_upgrade, mcp_pre_remove
#   desktop_post_upgrade, desktop_pre_remove
#
# Nothing here ever fails the package operation: a step that cannot run (no
# systemd in a chroot or a container build) is skipped.

sockets_list=/usr/lib/ibexwall/sockets.list
ibexwalld_bin=/usr/bin/ibexwalld
# Written when a removal could not undo everything; a purge then keeps the data.
cleanup_marker=/var/lib/ibexwall/cleanup.failed
was_enabled=no

have_systemd() {
    [ -d /run/systemd/system ]
}

# True on the first install: the state directory does not exist yet. Must be
# asked before tmpfiles creates it.
fresh_install=no

post_install() {
    fresh_install=no
    [ -d /var/lib/ibexwall ] || fresh_install=yes
    systemd-sysusers /usr/lib/sysusers.d/ibexwall.conf /usr/lib/sysusers.d/ibexwall-dns.conf >/dev/null 2>&1 || true
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/ibexwall.conf >/dev/null 2>&1 || true
    # The profiles must be loaded before the first unit starts, or it starts
    # unconfined. ibexwall-apparmor is configured after this package, but in
    # the same transaction its files are already unpacked.
    [ ! -e "$apparmor_share/usr.bin.ibexwalld" ] || apparmor_load
    if have_systemd; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        # shellcheck disable=SC2046
        {
            systemctl preset $(cat "$sockets_list") >/dev/null 2>&1 || true
            systemctl start $(cat "$sockets_list") >/dev/null 2>&1 || true
        }
        # The connection monitor runs by default on a fresh install. Later
        # it follows the person's choice. Versions before 0.2 recorded no
        # choice, so an upgrade that finds none keeps what systemd has: a
        # monitor that was turned off on purpose stays off.
        choice=$(cat /var/lib/ibexwall/monitor.choice 2>/dev/null || true)
        if [ "$choice" = on ] || { [ "$choice" != off ] && [ "$fresh_install" = yes ]; } ||
            { [ -z "$choice" ] && [ "$was_enabled" = yes ]; }; then
            systemctl enable --now ibexwall-monitor.service >/dev/null 2>&1 || true
        fi
    fi
}

post_upgrade() {
    # Read before post_install touches anything.
    was_enabled=no
    if have_systemd && systemctl is-enabled --quiet ibexwall-monitor.service >/dev/null 2>&1; then
        was_enabled=yes
    fi
    post_install
    if have_systemd; then
        # The sockets keep listening; the daemon starts again on the new
        # binaries the next time something connects. The resolver and the
        # monitor are long running and would keep the old binaries until the
        # next boot: only the ones running are restarted.
        systemctl try-restart ibexwalld.service ibexwall-dns.service ibexwall-monitor.service >/dev/null 2>&1 || true
        systemctl try-restart 'ibexwall-plugin-*.service' >/dev/null 2>&1 || true
    fi
}

pre_remove() {
    if have_systemd; then
        # The monitor first: it wants the daemon and restarts when the
        # daemon goes, which would start the daemon again mid-removal.
        systemctl disable --now ibexwall-monitor.service >/dev/null 2>&1 || true
        # The watcher too: the cleanup below undoes changes to mcp.toml, which
        # would restart the server mid-removal, and its enable link must go.
        systemctl disable --now ibexwall-mcp.path >/dev/null 2>&1 || true
        # ClamAV cannot write into the state directory, so its report is its
        # own; it belongs to no package and the removal takes it away.
        rm -f /var/lib/clamav/ibexwall-av-scan.log
        # Stop taking connections, then undo, then stop the rest.
        systemctl stop ibexwalld.socket ibexwalld.service >/dev/null 2>&1 || true
        if [ -x "$ibexwalld_bin" ]; then
            # An earlier removal's failure says nothing about this one.
            rm -f "$cleanup_marker"
            if ! "$ibexwalld_bin" --cleanup; then
                echo "ibexwall: some changes could not be undone; the message above says which" >&2
                # A purge must then keep the snapshots and the audit trail
                # that a later rollback needs.
                : >"$cleanup_marker" 2>/dev/null || true
            fi
        fi
        # shellcheck disable=SC2046
        systemctl disable --now $(cat "$sockets_list") >/dev/null 2>&1 || true
        systemctl stop 'ibexwall-plugin-*.service' ibexwall-dns.service ibexwall-mcp.service >/dev/null 2>&1 || true
        # The enable link survives a disable that raced with a unit file going
        # away; it is ours, so make sure.
        rm -f /etc/systemd/system/multi-user.target.wants/ibexwall-mcp.path
    fi
}

post_remove() {
    if have_systemd; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
}

# The MCP server's package. The server stays off until the settings turn
# remote access on; its watcher is what notices that.
mcp_post_install() {
    have_systemd || return 0
    systemctl daemon-reload >/dev/null 2>&1 || true
    # Watches mcp.toml: the server restarts when the access settings change.
    systemctl enable --now ibexwall-mcp.path >/dev/null 2>&1 || true
}

mcp_post_upgrade() {
    mcp_post_install
    have_systemd || return 0
    systemctl try-restart ibexwall-mcp.service >/dev/null 2>&1 || true
}

# Only the server and its watcher: the daemon and what it changed are the
# core package's, and stay.
mcp_pre_remove() {
    have_systemd || return 0
    # The watcher first, or it starts the server again as it stops.
    systemctl disable --now ibexwall-mcp.path >/dev/null 2>&1 || true
    systemctl stop ibexwall-mcp.service >/dev/null 2>&1 || true
    # The enable link survives a disable that raced with a unit file going
    # away; it is ours, so make sure.
    rm -f /etc/systemd/system/multi-user.target.wants/ibexwall-mcp.path
}

# The desktop package. The session agent is a user unit of each person logged
# in, so a script that runs as root reaches it through that person's manager.
desktop_agents() {
    have_systemd || return 0
    loginctl list-users --no-legend 2>/dev/null | while read -r _ user _; do
        systemctl --user --machine="$user@.host" "$1" ibexwall-agent.service >/dev/null 2>&1 || true
    done
}

# The agent keeps the old binary until it restarts; it asks for the window
# again when the next held connection needs it.
desktop_post_upgrade() {
    desktop_agents try-restart
}

desktop_pre_remove() {
    desktop_agents stop
}

# What a purge removes: the user's data, kept until now (state, audit chain,
# settings). Only the formats that have a purge call it. The debian postrm
# gets a copy of this function at build time (packaging/deb/debian/rules),
# because this file is already gone when a purge runs.
# When the removal could not undo every change, the snapshots and the audit
# trail (state.db) stay: they are what a rollback needs.
purge_data() {
    rm -rf /var/lib/ibexwall-mcp /var/lib/ibexwall-dns /etc/ibexwall /run/ibexwall
    if [ -e /var/lib/ibexwall/cleanup.failed ]; then
        echo "ibexwall: cleanup had failed; keeping /var/lib/ibexwall/snapshots and state.db" >&2
        find /var/lib/ibexwall -mindepth 1 -maxdepth 1 \
            ! -name snapshots ! -name 'state.db*' -exec rm -rf {} + 2>/dev/null || true
    else
        rm -rf /var/lib/ibexwall
    fi
}

# AppArmor (Debian and Ubuntu, package ibexwall-apparmor). The profiles live
# under /usr/share/ibexwall/apparmor and are linked into /etc/apparmor.d, so a
# removal takes them away with nothing left behind.
apparmor_share=/usr/share/ibexwall/apparmor
apparmor_profiles="usr.bin.ibexwalld usr.bin.ibexwall-dns usr.bin.ibexwall-mcp usr.libexec.ibexwall.ibexwall-plugins"

apparmor_active() {
    [ -x /usr/sbin/apparmor_parser ] && [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]
}

apparmor_load() {
    [ -d /etc/apparmor.d ] || return 0
    ln -sfn "$apparmor_share/ibexwall" /etc/apparmor.d/ibexwall
    for profile in $apparmor_profiles; do
        ln -sf "$apparmor_share/$profile" "/etc/apparmor.d/$profile"
        if apparmor_active; then
            apparmor_parser -r -T -W "/etc/apparmor.d/$profile" || echo "ibexwall-apparmor: $profile did not load" >&2
        fi
    done
}

apparmor_install() {
    apparmor_load
    # The services already running are put under their profiles.
    if have_systemd && apparmor_active; then
        systemctl try-restart ibexwalld.service ibexwall-dns.service ibexwall-mcp.service >/dev/null 2>&1 || true
        systemctl try-restart 'ibexwall-plugin-*.service' >/dev/null 2>&1 || true
    fi
}

apparmor_remove() {
    for profile in $apparmor_profiles; do
        if apparmor_active; then
            apparmor_parser -R "/etc/apparmor.d/$profile" 2>/dev/null || true
        fi
        rm -f "/etc/apparmor.d/$profile"
        # The compiled copy apparmor_parser keeps.
        rm -f /var/cache/apparmor/*/"$profile"
    done
    rm -f /etc/apparmor.d/ibexwall
}

# SELinux (Fedora and the like, package ibexwall-selinux). The policy module
# gives the resolver, the MCP server and the plugins domains of their own; the
# files are labelled by it, and the services already running are restarted so
# they start in their domains.
selinux_paths="/usr/bin/ibexwall-dns /usr/bin/ibexwall-mcp /usr/libexec/ibexwall /etc/ibexwall /var/lib/ibexwall /var/lib/ibexwall-mcp /run/ibexwall"

selinux_install() {
    # shellcheck disable=SC2086
    restorecon -R $selinux_paths >/dev/null 2>&1 || true
    if have_systemd; then
        systemctl try-restart ibexwalld.service ibexwall-dns.service ibexwall-mcp.service >/dev/null 2>&1 || true
        systemctl try-restart 'ibexwall-plugin-*.service' >/dev/null 2>&1 || true
    fi
}

# Run before the module is removed: the processes leave their domains.
selinux_remove() {
    if have_systemd; then
        systemctl stop ibexwall-dns.service ibexwall-mcp.service >/dev/null 2>&1 || true
        systemctl stop 'ibexwall-plugin-*.service' >/dev/null 2>&1 || true
    fi
}
