# SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Three ways to build:
#   from source:   rpmbuild -ba ibexwall.spec   (runs `cargo xtask stage`)
#   from a staged tree, as CI does for a release it has already built:
#   rpmbuild -bb --define 'prebuilt_stage /path/to/stage' ibexwall.spec
#   from the published release packages, as COPR does: srpm.sh makes the SRPM
#   (it sets from_release); only the SELinux policy is built on the builder.
# The stage directory holds `root/` (the installed layout) and `stage-lists/`
# (which package owns which file); see `cargo xtask stage`.

%global debug_package %{nil}
%global __strip /bin/true

Name:           ibexwall
Version:        0.10.0
Release:        1%{?dist}
Summary:        Security center for Linux
License:        GPL-3.0-or-later
URL:            https://github.com/nubian-ibex/ibexwall
%if 0%{?from_release}
# %%define, not %%global: _builddir is read where it is used.
%define prebuilt_stage %{_builddir}/stage
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}.release.rpm
Source2:        %{name}-desktop-%{version}.release.rpm
Source3:        %{name}-mcp-%{version}.release.rpm
BuildRequires:  cpio
ExclusiveArch:  x86_64
%endif
%{!?prebuilt_stage:Source0: %{name}-%{version}.tar.gz}
%{!?prebuilt_stage:BuildRequires: cargo, rust, systemd-rpm-macros}
BuildRequires:  make
BuildRequires:  systemd-rpm-macros
Requires:       nftables
Requires:       polkit
Requires:       systemd
Suggests:       chrony
Suggests:       firewalld

%description
IbexWall shows how secure a Linux computer is, explains what to fix, and fixes
it with changes you review first and can undo. This package holds the daemon,
the command line, the resolver and the plugins; nothing it does is applied
without a plan, a snapshot and your approval.

%package desktop
Summary:        IbexWall desktop app and session agent
Requires:       %{name} = %{version}-%{release}
# By soname: Leap and SLE package the WebKitGTK 4.1 library under another
# name than Fedora, and both provide this one.
Requires:       libwebkit2gtk-4.1.so.0()(64bit)
Requires:       gtk3
Recommends:     libayatana-appindicator-gtk3

%description desktop
The IbexWall window and tray icon, and the agent that asks you about a held
connection.

%package mcp
Summary:        IbexWall MCP server for AI assistants
Requires:       %{name} = %{version}-%{release}

%package selinux
Summary:        IbexWall SELinux policy
BuildRequires:  selinux-policy-devel
Requires:       %{name} = %{version}-%{release}
Requires:       selinux-policy-targeted
Requires(post): policycoreutils
Requires(postun): policycoreutils
%{!?selinux_src:%global selinux_src %{_builddir}/%{name}-%{version}/packaging/selinux}

%description selinux
Confines the secure DNS resolver, the MCP server and the plugins with SELinux
domains of their own, and labels IbexWall's files. The plugins read the system
and change none of it.

%description mcp
The MCP server that lets an AI assistant read your security status and
suggest changes. It can never apply one. The HTTPS mode is off until you
turn it on.

%prep
%if 0%{!?prebuilt_stage:1}
%autosetup
%endif
%if 0%{?from_release}
%setup -q
# The published packages' files become the staged tree %%install reads.
mkdir -p %{prebuilt_stage}/root %{prebuilt_stage}/stage-lists
for pkg in ibexwall ibexwall-desktop ibexwall-mcp; do
    rpm=%{_sourcedir}/$pkg-%{version}.release.rpm
    lists=%{prebuilt_stage}/stage-lists/$pkg
    rpm2cpio $rpm > $pkg.cpio
    (cd %{prebuilt_stage}/root && cpio -idm --quiet) < $pkg.cpio
    rm $pkg.cpio
    rpm -qp --qf '[%%{FILEMODES:perms} %%{FILENAMES}\n]' $rpm > $pkg.contents
    awk '$1 ~ /^d/ { print $2 }' $pkg.contents > $lists.dirs
    awk '$1 !~ /^d/ { print $2 }' $pkg.contents > $lists.list
    test -s $lists.list
done
%endif

%build
%if 0%{!?prebuilt_stage:1}
cargo xtask stage --destdir %{_builddir}/stage/root
%endif
make -C %{selinux_src} -f %{_datadir}/selinux/devel/Makefile ibexwall.pp

%install
%if 0%{?prebuilt_stage:1}
stage=%{prebuilt_stage}
%else
stage=%{_builddir}/stage
%endif
# Only what each RPM package owns: the staged tree also holds the AppArmor
# profiles, which are for Debian and Ubuntu.
for pkg in ibexwall ibexwall-desktop ibexwall-mcp; do
    sed 's#^/##' "$stage/stage-lists/$pkg.list" | tar -C "$stage/root" -cf - -T - | tar -C %{buildroot} -xf -
    { sed 's/^/%dir /' "$stage/stage-lists/$pkg.dirs"; cat "$stage/stage-lists/$pkg.list"; } > %{_builddir}/$pkg.files
done

install -Dm644 %{selinux_src}/ibexwall.pp %{buildroot}%{_datadir}/selinux/packages/ibexwall.pp

%files -f %{_builddir}/ibexwall.files
%files desktop -f %{_builddir}/ibexwall-desktop.files
%files mcp -f %{_builddir}/ibexwall-mcp.files
%files selinux
%{_datadir}/selinux/packages/ibexwall.pp

%post
. /usr/lib/ibexwall/package-scripts.sh
post_install

%post mcp
. /usr/lib/ibexwall/package-scripts.sh
# $1 is how many copies are installed: 1 a fresh install, 2 an upgrade. The
# old package had no scriptlets, so the upgrade is told apart here.
if [ "$1" -ge 2 ]; then
    mcp_post_upgrade
else
    mcp_post_install
fi

%preun mcp
if [ "$1" -eq 0 ]; then
    . /usr/lib/ibexwall/package-scripts.sh
    mcp_pre_remove
fi

%postun mcp
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%post desktop
if [ "$1" -ge 2 ]; then
    . /usr/lib/ibexwall/package-scripts.sh
    desktop_post_upgrade
fi

%preun desktop
if [ "$1" -eq 0 ]; then
    . /usr/lib/ibexwall/package-scripts.sh
    desktop_pre_remove
fi

%post selinux
. /usr/lib/ibexwall/package-scripts.sh
%selinux_modules_install %{_datadir}/selinux/packages/ibexwall.pp
selinux_install

%preun selinux
if [ "$1" -eq 0 ]; then
    . /usr/lib/ibexwall/package-scripts.sh
    selinux_remove
fi

%postun selinux
if [ "$1" -eq 0 ]; then
    %selinux_modules_uninstall ibexwall
    # Labels of a module that is gone mean nothing; the files get the usual ones.
    # /run too: the main package's removal still deletes the socket there.
    restorecon -R /var/lib/ibexwall /var/lib/ibexwall-mcp /var/lib/ibexwall-dns /etc/ibexwall /run/ibexwall >/dev/null 2>&1 || :
fi

%preun
. /usr/lib/ibexwall/package-scripts.sh
# $1 is how many copies stay installed: 0 is a removal, 1 an upgrade.
if [ "$1" -eq 0 ]; then
    pre_remove
fi

%postun
# The scripts file belongs to this package, so after a removal it is gone.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi
if [ "$1" -ge 1 ]; then
    . /usr/lib/ibexwall/package-scripts.sh
    post_upgrade
fi

%changelog
* Sun Dec 27 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.10.0-1
- The 0.10.0 release: the fix next to each failing check, traffic and
  per-program control that hold, packages and tests on openSUSE Leap 16;
  see CHANGELOG.md.

* Wed Dec 09 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.9.1-1
- Remote access to the assistant server starts and follows its settings;
  see CHANGELOG.md.

* Wed Dec 02 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.9.0-1
- The 0.9.0 release: traffic volume per program, Ask and Block by name on
  Debian and Ubuntu, and openSUSE Leap 16; see CHANGELOG.md.

* Sat Nov 28 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.8.0-1
- The 0.8.0 release: parallel plugin checks, scans from the app, the
  compliance round and four more frameworks; see CHANGELOG.md.

* Thu Nov 26 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.7.0-1
- System snapshots with snapper around risky changes; see CHANGELOG.md.

* Thu Nov 26 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.5.1-1
- The History screen loads again in the app; the settings file in Settings;
  see CHANGELOG.md.

* Tue Nov 25 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.5.0-1
- The portable state file: export and import what was chosen; see
  CHANGELOG.md.

* Thu Nov 20 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.4.1-1
- The screen reflects an applied change right away; see CHANGELOG.md.

* Thu Nov 20 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.4.0-1
- Restore points: name the state now, undo everything committed after it
  later; see CHANGELOG.md.

* Thu Nov 20 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.3.0-1
- The app queues changes in a bar with a three step review panel, Secure DNS
  in tabs, and the version in the sidebar; see CHANGELOG.md.

* Wed Nov 18 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.2.1-1
- Fixes from the 2026-11-15 audit and a full Ask queue that follows the
  fallback; see CHANGELOG.md.

* Fri Nov 13 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.2.0-1
- Turn on the installed firewall, ports inside allowed ranges, block lists,
  the connection monitor and a first-run welcome; see CHANGELOG.md.

* Mon Nov 09 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.1.1-1
- Changes from the desktop ask for a password; the resolver's answers reach
  the monitor; see CHANGELOG.md.

* Thu Nov 05 2026 Nubian Ibex <maintainers@nubian-ibex.invalid> - 0.1.0-1
- First package.
