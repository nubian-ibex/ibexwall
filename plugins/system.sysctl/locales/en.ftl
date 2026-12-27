sysctl-off-title = A kernel security setting is below the reference
sysctl-off-summary = { $key } is { $current }; the reference value is { $want }.
sysctl-may-affect-ptrace = Attaching a debugger to an already running program (gdb, strace) stops working.
sysctl-may-affect-bpf = Programs that load eBPF without privileges stop working. IbexWall is not affected: it runs privileged.
sysctl-may-affect-kexec = Cannot be undone without a reboot: kexec loading stays disabled until then.
sysctl-may-affect-rp-filter = May break VPNs and machines with several network routes.
sysctl-may-affect-sysrq = The SysRq emergency keys stop working.
sysctl-may-affect-ipv6-ra = IPv6 addresses and routes that your router announces are no longer accepted, so IPv6 may stop working on networks that rely on them.
sysctl-may-affect-sack = Downloads can be slower on lossy connections.
sysctl-may-affect-userns = Programs that build their own sandbox without privileges stop working: Flatpak, Chromium and Firefox sandboxes, rootless containers. So do systemd services that use PrivateUsers=, such as colord and upower: they fail to start.
detect-sysctl-title = Kernel security settings today
detect-sysctl-ok = All { $total } recommended kernel settings are already in place.
detect-sysctl-open = { $have } of { $total } recommended kernel settings are in place. Missing: { $missing } (and { $more } more). A suggested change that sets them is ready to review below.
detect-sysctl-unreadable = The kernel settings could not be read here, so nothing is suggested.
