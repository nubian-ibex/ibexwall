app-name = IbexWall
app-tagline = System protection
nav-label = Main navigation
nav-overview = Overview
nav-plugins = Plugins
nav-posture = System posture
nav-history = History
nav-settings = Settings
sidebar-status-checking = Connecting to the service…
sidebar-status-active = Protection active
sidebar-status-running = Service running
sidebar-version = Version
sidebar-status-degraded = Service partly working
sidebar-status-offline = Service not responding
sidebar-status-no-access = No access to the service
skip-to-content = Skip to content

overview-title = Overview
overview-last-check = Last full check { $when }
overview-never-checked = No check has run yet
overview-check-now = Check now
overview-checking = Checking…
overview-status-protected = Your computer is protected
overview-status-attention = Your computer can be better protected
overview-status-unknown = Let's check your computer
overview-badge-protected = Protected
overview-badge-attention = Attention
overview-badge-unknown = Not checked
overview-summary =
    { $failed ->
        [0] All { $assessed } checks that can run here are in order.
        [one] { $passed } of { $assessed } checks are in order. There is 1 recommendation that makes the system safer.
       *[other] { $passed } of { $assessed } checks are in order. There are { $failed } recommendations that make the system safer.
    }
overview-summary-unknown = Run a check to see how well this computer is protected. Nothing is changed.
overview-view-recommendation = See recommendation
overview-view-all = See all protections
overview-run-first = Run the first check
overview-protections = Protections
overview-recommendation = Recommendation
overview-not-assessed =
    { $count ->
        [one] 1 check cannot be assessed yet.
       *[other] { $count } checks cannot be assessed yet.
    }

trust-no-change = Nothing changes on your system without your approval
trust-undo = Every change can be undone
trust-open = Open and auditable code
trust-local = Your data stays on this computer

score-label = Score { $score } out of 100
score-none = No score yet
score-of = of 100

card-boot = Secure boot
card-disk = Encrypted disk
card-firewall = Firewall
card-confinement = Program limits
card-accounts = Administrator access
card-ports = Network exposure
card-updates = Updates and firmware
card-other = Other checks
card-state-ok = In order
card-state-attention = Attention
card-state-unknown = Not assessed
card-detail-checks = { $count } checks

outcome-pass = In order
outcome-fail = Attention
outcome-not-applicable = Not applicable here
outcome-not-assessed = Not assessed yet

severity-info = Info
severity-low = Low
severity-medium = Medium
severity-high = High
severity-critical = Critical

state-loading = Loading…
state-empty-title = Nothing to show yet
state-empty-body = Run a check and the results will appear here.
state-error-title = Cannot reach the IbexWall service
state-error-body = The protection service did not answer. Your protections keep working; this window just cannot read their state.
state-denied-title = Permission needed
state-denied-body = Your account is not allowed to read this information. Ask an administrator to allow { $action }.
state-retry = Try again

theme-label = Theme
theme-system = Follow system
theme-light = Light
theme-dark = Dark
language-label = Language

plugins-title = Plugins
plugins-subtitle = Every protection is a plugin you can turn on or off
plugins-kind-check = Read-only
plugins-kind-control = Changes the system
plugins-kind-monitor = Watches
plugins-origin-official = Official
plugins-origin-community = Community
plugins-origin-local = Local
plugins-enabled = On
plugins-disabled = Off
plugins-detail = Detail
plugins-close = Close detail
plugins-permissions = What this plugin can do
plugins-permissions-write = Change files under { $paths }
plugins-permissions-units = Control services: { $units }
plugins-permissions-sysctl = Set kernel parameters: { $keys }
plugins-permissions-exec = Run programs: { $commands }
plugins-permissions-nft = Add firewall rules with its own prefix
plugins-permissions-none = Read the system; it cannot change anything
plugins-findings = Open findings
plugins-no-findings = No open findings
plugins-locked = Set by your organization
plugins-incompatible = Not compatible with this system

change-review = Review and apply
change-review-hint = Nothing changes yet: you review the exact changes first.
change-done = Applied: this change is in place.
changebar-label = Changes ready
changebar-title =
    { $count ->
        [one] 1 change ready
       *[other] { $count } changes ready
    }
changebar-note = Nothing changes on your system until you apply.
changebar-discard = Discard
changebar-review = Review and apply
panel-title-review = Review changes
panel-title-applying = Applying
panel-title-keep = Keep or undo
panel-title-done = Done
panel-step-review = Review
panel-step-apply = Apply
panel-step-keep = Keep
panel-steps-label = Steps
panel-close = Close
panel-planning = Preparing the exact list of changes…
panel-review-note = This is the exact list of what will change. Nothing has changed yet.
panel-apply =
    { $count ->
        [one] Apply 1 change
       *[other] Apply { $count } changes
    }
panel-applying-note = Applying the changes. If your system asks for a password, enter it in its dialog.
panel-keep-note = The changes are active. If everything still works, keep them; otherwise undo.
panel-expired = Time ran out, so the changes were undone.
panel-stopped = Nothing was kept.
applying = Applying…
confirm-title = Keep the changes?
plan-expires = This preview expires { $when }

may-affect-label = What this can affect
may-affect-title = This can affect
restore-point-note = A restore point ({ $point }) is created before anything changes.

keep-changes-title = Keep the changes
keep-changes-prompt = Keep the changes? ({ $seconds } s left, they are undone automatically after that)
keep-changes = Keep changes
undo-changes = Undo changes

applied-committed = Changes applied
applied-rolled-back = Changes undone
simulate-empty = Nothing to change

posture-title = System posture
posture-subtitle = Every check, what it means and what it is worth
posture-how-title = How we calculate
posture-how-intro = Each check has a weight by severity. The score is the sum of the weights of the checks in order, divided by the weights of the checks that apply on this computer.
posture-how-weight = Weight
posture-how-outcome = Status
posture-how-na = Checks that do not apply here and checks that cannot be assessed yet do not count for or against the score.
posture-recommendation = Recommendation
posture-checks = Checks
posture-ok-summary = Already protected ({ $count })
posture-open-findings = Open findings ({ $count })
posture-filter-severity = Severity
posture-filter-plugin = Area
posture-filter-all = All
posture-filter-count = { $count ->
    [one] 1 shown
   *[other] { $count } shown
}
posture-check-no-detail = No explanation recorded for this check yet.
finding-fix-none = No one-click fix for this one: the explanation above says what to change.

history-title = History
history-rp-title = Restore points
history-rp-body = A marker you can go back to: everything IbexWall changed after it is undone, newest first.
history-rp-go = Go back
history-rp-after = undoes the changes made after it
history-rp-plan = About to be undone
history-rp-plan-count =
    { $count ->
        [one] Going back to "{ $name }" undoes 1 change:
       *[other] Going back to "{ $name }" undoes { $count } changes, newest first:
    }
history-rp-name = Name
history-rp-name-hint = for example before-experiment
history-rp-create = Create
history-rp-empty = No restore points yet. Create one before you try something big.
history-subtitle = Every change, who approved it and what happened
history-actor-user = { $actor }
history-actor-system = IbexWall itself
history-result-committed = Applied and kept
history-result-rolled_back = Undone
history-result-pending_confirm = Waiting for confirmation
history-result-failed = Failed (undone)
history-empty-title = Nothing has changed yet
history-empty-body = When you apply a protection, it shows up here with a way to undo it.
history-undo = Undo this change
history-view = View

settings-title = Settings
settings-subtitle = Appearance, language and settings file

nav-dns = Secure DNS
dns-title = Secure DNS
dns-subtitle = Encrypt your DNS lookups and block trackers and malicious domains
dns-tabs-label = Settings
dns-tab-provider = Provider
dns-tab-lists = Block lists
dns-tab-protection = Protection
dns-tab-own = Own servers
dns-tab-changed = Changed, not applied yet
dns-unavailable-title = Secure DNS is not available
dns-unavailable-body = The Secure DNS plugin is not installed on this computer.
dns-status-off = Secure DNS is off
dns-status-off-body = Your computer sends DNS lookups through the network's own server.
dns-status-pass = Your DNS lookups are encrypted
dns-status-pass-body = The local resolver is running and answering for this computer.
dns-status-fail = Secure DNS is on but not working
dns-status-fail-body = The local resolver is not answering. Review the settings below or turn it off.
dns-status-not_applicable = Secure DNS does not apply here
dns-status-not_applicable-body = This system does not use the setup Secure DNS works with.
dns-status-not_assessed = This system cannot be checked yet
dns-status-not_assessed-body = Secure DNS works with systemd-resolved or NetworkManager. Other setups are not supported yet.
dns-status-unknown = Checking
dns-status-unknown-body = The result will appear after the next check.
dns-status-stale = Your DNS lookups may be blocked
dns-status-stale-body = Secure DNS was applied for a DNS setup this computer no longer uses.
dns-provider = Provider
dns-provider-quad9 = Quad9
dns-provider-quad9-logs = does not record user IP addresses
dns-provider-cloudflare = Cloudflare
dns-provider-cloudflare-logs = truncates IP addresses and deletes them within 25 hours
dns-jurisdiction = Jurisdiction: { $code }
dns-transport = How lookups are encrypted
dns-transport-tls = DNS over TLS (recommended)
dns-transport-https = DNS over HTTPS
dns-transport-h3 = DNS over HTTPS (HTTP/3)
dns-transport-quic = DNS over QUIC
dns-list = Block list
dns-list-none = None
dns-list-hagezi-light = HaGeZi Light (fewest blocks)
dns-list-hagezi-normal = HaGeZi Normal
dns-list-hagezi-pro = HaGeZi Pro (recommended by its authors)
dns-list-hagezi-pro-plus = HaGeZi Pro++ (more blocks)
dns-list-hagezi-ultimate = HaGeZi Ultimate (may break sites)
dns-list-oisd-small = OISD small
dns-list-oisd-big = OISD big
dns-list-stevenblack = StevenBlack unified hosts
dns-enforcement = Refuse unencrypted DNS
dns-enforcement-body = Programs cannot send plain DNS or DoT queries around Secure DNS.
dns-block-doh = Stop browsers from bypassing it
dns-block-doh-body = Asks Firefox to keep its own DNS off. Browser settings are never changed without your approval.

change-failed-title = IbexWall could not proceed
change-failed-other = The request failed. Nothing was changed.
change-waiting = Waiting for authorization. If your system asks for your password, enter it in the dialog.
notice-dismiss = Dismiss
checks-failed = Could not check: { $names }. The results shown there may be out of date.
auth-refused = The change was not authorized. It needs an administrator of this computer.
auth-required = This change needs an administrator password.
auth-no-agent = This change needs a password, but no password dialog could be shown. Open IbexWall from your desktop session, or use sudo ibexctl in a terminal.
change-locked = This setting is locked by your organisation.
change-unreachable = The IbexWall service is not answering. Nothing was changed.

dns-browser-policy = Turn off each browser's own encrypted DNS
dns-browser-policy-body = With your approval, writes the browser policy that keeps Firefox, Chrome, Chromium, Brave and Edge from using their own DoH servers. Only browsers installed on this computer are touched, and undoing the change removes the policy.

dns-provider-adguard = AdGuard DNS
dns-provider-adguard-logs = processes no personal data; only overall usage statistics
dns-provider-dns4eu = DNS4EU (protective)
dns-provider-dns4eu-logs = see the provider's privacy documentation

dns-counters-title = Since the resolver started
dns-counter-blocked-list = Domains blocked by the list
dns-counter-blocked-doh = Attempts to reach other DoH servers
dns-counter-forwarded = Lookups forwarded encrypted
dns-counter-errors = Upstream failures
dns-counters-updated = Updated { $when }.
dns-counters-not-running = The resolver is not reporting right now.
dns-counters-privacy = Counts only. IbexWall does not record which domains you look up.

nav-apps = Apps and network
apps-title = Apps and network
apps-subtitle = See which programs use the internet and where they connect.
apps-mode-allow = Allow
apps-mode-allow-body = Free access to the internet.
apps-mode-monitor = Monitor
apps-mode-monitor-body = Free access, but everything is recorded.
apps-mode-ask = Ask
apps-mode-ask-body = You decide at every new destination.
apps-mode-block = Block
apps-mode-block-body = No access to the internet.
apps-mode-unavailable = Not available while the connection monitor is off or the kernel withholds program tracing.
apps-mode-unavailable-container = Ask cannot hold a container's connections. Allow or block it instead.
apps-mode-failed = Could not change the mode. Try again.
apps-mode-group = Network mode for { $app }
apps-monitor-running = The connection monitor is running.
apps-monitor-limited = The connection monitor is running with a limit: { $reason }
apps-monitor-limited-body = With this limit, rules for a program by name (Ask, Block) cannot act on its connections: they stay on Monitor. What still works: the list, the totals and rules matched by cgroup, such as Flatpak. The limit comes from the system's own kernel setting; see the troubleshooting guide.
apps-monitor-off = The connection monitor is off: { $reason }
apps-monitor-off-body = Apps and destinations appear here once it is running. Nothing is blocked while it is off.
apps-monitor-turn-on = Turn on the connection monitor
apps-search = Search apps
apps-filters = Filter apps
apps-filter-all = All · { $count }
apps-filter-active = Connected now · { $count }
apps-filter-new = New · { $count }
apps-list-label = Apps
apps-empty-title = No apps seen yet
apps-empty-body = Programs appear here after their first connection.
apps-none-match = No app matches your search.
apps-kind-flatpak = Flatpak
apps-kind-snap = Snap
apps-kind-desktop_app = App
apps-kind-system_service = System service
apps-kind-container = Container
apps-kind-cli = Program
apps-kind-unknown = Unknown
apps-new-badge = New
apps-summary =
    { $destinations ->
        [one] 1 destination
       *[other] { $destinations } destinations
    } · { $connections ->
        [one] 1 connection
       *[other] { $connections } connections
    }
apps-last-activity = Last activity { $when }
apps-select = Show details for { $app }
apps-details-title = Details
apps-details-hint = Choose an app to see where it connects.
apps-package = Package: { $name }
apps-exe = Program file: { $path }
apps-first-seen = First seen { $when }
apps-where = Where it connects
apps-no-destinations = No destinations recorded yet.
apps-no-domain = no domain known
apps-port = port { $port }
apps-times =
    { $count ->
        [one] 1 time
       *[other] { $count } times
    }
apps-block-title = Cut this app's network access
apps-block-body = Flatpak will start this app without network access. You can undo it from History.
apps-block-scope = Works for Flatpak apps installed for the whole system. Apps installed for a single user cannot be changed from here.
apps-block-start = Block network access
apps-block-enable-failed = Could not turn on the Flatpak network plugin.
apps-block-unavailable = Blocking is not available on this system.
apps-block-other = Blocking a single app arrives with the firewall, in a later version.
apps-volume = { $size } in 24 h
apps-traffic-title = Use in the last 24 hours
apps-traffic-label = Data received and sent by this app in the last 24 hours, every 15 minutes
apps-traffic-received = Received { $size }
apps-traffic-sent = Sent { $size }
apps-traffic-none = Nothing counted in the last 24 hours.
apps-traffic-from = 24 hours ago
apps-traffic-now = Now
apps-traffic-note = Counts what crosses the network, headers included, as a network counter does. Connections an app accepts and traffic inside this computer are not counted.
apps-privacy = Everything shown stays on this computer. Only counts, times and totals of bytes are kept, never what was sent.

nav-firewall = Firewall
firewall-title = Firewall
firewall-subtitle = Choose who can reach this computer, through the firewall your system already uses.
firewall-manager = Managed by { $manager }
firewall-manager-firewalld = firewalld
firewall-manager-ufw = ufw
firewall-manager-nftables = IbexWall's own protection
firewall-status-active = The firewall is on
firewall-status-inactive = The firewall is off
firewall-status-unknown = The state of the firewall is unknown
firewall-switch-on = The firewall is on: switch it off
firewall-switch-off = The firewall is off: switch it on
firewall-own-off-hint = This is IbexWall's own protection. To turn it off, undo the change that turned it on, in History.
firewall-zone = Zone: { $zone }
firewall-inactive-body = Nothing is filtering connections that come in from other computers.
firewall-enable-body = Connections from other computers are refused, except ones you started, local traffic, network setup and the services listening right now, so your current session keeps working. Container and VPN interfaces are left alone.
firewall-enable-keep = Keep what is listening reachable
firewall-turn-on-body = { $manager } is installed but off, so nothing filters what comes in. IbexWall can turn it on through { $manager } itself; the services listening right now stay reachable, so your current session keeps working, and you have a moment to keep or undo the change.
firewall-allowed-ports = Allowed ports
firewall-allowed-services = Allowed services
firewall-none = None
firewall-allowed-summary = Already allowed ({ $count })
firewall-remove = Remove { $what }
firewall-add-title = Allow a port
firewall-port = Port
firewall-protocol = Protocol
firewall-allow = Allow this port
firewall-port-invalid = Enter a port between 1 and 65535.
firewall-forms-off = Turn the firewall on first (the card above): until then there is nothing to add a port to.
firewall-port-covered = { $port } is already allowed by this rule: { $rule }. It needs no rule of its own.
firewall-service-title = Allow a service
firewall-service-name = Service name
firewall-service-allow = Allow this service
firewall-service-invalid = Use letters, digits, dashes and underscores.
firewall-listening-title = Listening on every address
firewall-listening-body = These programs accept connections on all network interfaces. Ports with no rule of their own may still be reachable through a service or a default.
firewall-other-title = Rules read but not edited
firewall-profiles-title = Network profile
firewall-profiles-body = A profile decides how much of this computer a network may see.
firewall-profile-home = Home
firewall-profile-home-body = Other devices at home may reach shared services.
firewall-profile-work = Work
firewall-profile-work-body = The rules of a workplace network.
firewall-profile-public = Public
firewall-profile-public-body = A network you do not control: only what you chose is open.
firewall-profile-travel = Travel
firewall-profile-travel-body = Nothing comes in unasked. SSH is closed too.
firewall-profile-unavailable = Profiles need firewalld.
firewall-profile-apply = Switch to { $profile }
firewall-networks-title = Networks
firewall-network-suggestion = Suggested profile: { $profile }
firewall-kind-wired = Wired
firewall-kind-wifi_secured = Wi-Fi with a password
firewall-kind-wifi_open = Open Wi-Fi
firewall-kind-other = Other
firewall-warning-open-network = This network is open: anyone nearby can join it. Travel keeps everything closed.
firewall-warning-unknown-network = IbexWall does not know this kind of network. Travel keeps everything closed.

prompt-title = { $app } wants to access the internet
prompt-destination = Destination
prompt-program = Program
prompt-address = Address
prompt-allow = Allow
prompt-block = Block
prompt-scope-label = Remember this decision
prompt-scope-always = Always, for this app
prompt-scope-destination = Only for this destination
prompt-scope-once = Only this time
prompt-countdown = No answer in { $seconds } s, the connection goes through.
prompt-more = { $count } more waiting
prompt-failed = Could not send the answer. It may have expired.
risk-reboot-to-revert = This cannot be undone until the computer restarts. Undoing the change in History will not bring it back.

nav-assistant = Assistant
assistant-title = AI assistant
assistant-subtitle = Changes an AI assistant suggested, waiting for your decision
assistant-promise-title = What an assistant can and cannot do
assistant-promise-propose = It can read your security status and suggest changes. It cannot apply, approve or undo anything.
assistant-promise-log = Everything it does is written to a log that shows if a line was removed.
assistant-promise-undo = Every change you approve can be undone from History. Changes that cannot be undone are never accepted.
assistant-pending-title = Waiting for you ({ $count })
assistant-decided-title = Decided
assistant-empty-title = No suggestions yet
assistant-empty-body = When an assistant you connected suggests a change, it appears here. Nothing is applied until you approve it.
assistant-from = Suggested by { $client } (an AI)
assistant-would-do = What would change
assistant-says = Written by the AI, not checked by IbexWall
assistant-reversible-immediate = Can be undone right away
assistant-reversible-reboot = Can be undone after a restart
assistant-confirm-needed = You will have a few seconds to confirm after it is applied.
assistant-approve = Approve and apply
assistant-reject = Reject
assistant-status-pending = Waiting
assistant-status-approved = Approved
assistant-status-rejected = Rejected
assistant-status-expired = Expired
assistant-stale = The plan changed since it was suggested, so nothing was applied. Ask the assistant to suggest it again.
assistant-failed = The decision could not be sent. The suggestion may have expired.

dns-own-title = Your own DNS servers
dns-own-body = Use a resolver you trust or must use: your router, your company's server or your VPN's. Lookups for everything else stay encrypted.
dns-network-title = Your network offers DNS servers
dns-network-body = Secure DNS does not use these on its own, so nothing happens to your lookups until you choose.
dns-network-use = Use { $address }
dns-plain-warning = Lookups routed to { $servers } go without encryption to that local server; anyone on that network can read them.
dns-own-enable = Use my own servers instead of a provider
dns-own-primary = First server (IP address)
dns-own-secondary = Second server, used if the first does not answer (optional)
dns-own-transport = How it is reached
dns-own-plain = Without encryption (local network only)
dns-own-tls = Encrypted (DNS over TLS)
dns-own-name = Name on the server's certificate
dns-own-order = The first server answers; the second takes over when it cannot.
dns-own-split-title = Internal domains
dns-own-split-body = Names under these domains (for example your company's) go to a different local server; everything else uses the servers above.
dns-own-domains = Domains, separated by commas
dns-own-route = Server for those domains (IP address)
dns-own-problem-primary = Enter the first server.
dns-own-problem-address = One of the addresses is not a valid IP address.
dns-own-problem-public-plain = Unencrypted DNS is only allowed for addresses on your own network. Use the encrypted option for public servers.
dns-own-problem-name = An encrypted server needs the name on its certificate.
dns-own-problem-domain = One of the domains is not valid.
dns-own-problem-route = Enter the server for the internal domains.
dns-own-problem-route-server = The server for internal domains must be an address on your own network.

connect-title = Connect an AI
connect-body = Pick the program you use, paste the text below into its settings, then choose what it may do. The AI reads your security status; it can never apply a change on its own.
connect-client = Program
connect-client-claude-code = Claude Code
connect-client-opencode = OpenCode
connect-client-vscode = VS Code
connect-client-cursor = Cursor
connect-client-gemini-cli = Gemini CLI
connect-card-remote = On this computer or over the network
connect-card-local = Only on this computer
connect-paste = Put this in { $where }:
connect-copy = Copy
connect-copied = Copied
connect-allow-title = What it may do
connect-allow-body = Without a choice here, an AI can only read your score and your findings.
connect-preset = Allowed
connect-preset-read = Read only
connect-preset-plan = Read and plan
connect-preset-propose = Read, plan and suggest changes
connect-preset-read-body = It sees your score, findings and recent events, and nothing else.
connect-preset-plan-body = It can also show you what a change would do, without making it.
connect-preset-propose-body = It can also leave a suggestion here for you to approve or reject. You decide; it never applies anything.
remote-title = Reach IbexWall from another computer
remote-body = Off by default. When on, an AI on another machine can connect over an encrypted connection, but only with a key you make here.
remote-on = On, listening at { $listen }
remote-off = Off
remote-tokens-title = Keys
remote-tokens-none = No keys yet.
remote-expires = expires { $day }
remote-no-expiry = does not expire
remote-revoke = Remove
remote-revoke-body = Removing a key stops it working at once. Review the change below.
remote-new-title = Make a key
remote-new-name = What it is for
remote-new-expires = Stops working on
remote-new-secret = Your own secret (optional)
remote-new-secret-help = Leave empty to have a strong one made for you. If you choose one, use at least 24 letters, digits, - or _, with plenty of variety.
remote-new-make = Make the key
remote-new-failed = The key could not be made. Check the name and the secret.
remote-token-once = Copy this key now. It is not shown again and IbexWall keeps only a fingerprint of it.
remote-token-env = On the other computer, keep it in the IBEXWALL_MCP_TOKEN environment variable, never in a file you share.
remote-token-review = Review the change below to let this key in.
remote-switch-title = Turn it on or off
remote-tls = It only speaks encrypted (TLS). Make the certificate above first.
remote-listen = Listen at
remote-listen-help = 127.0.0.1 keeps it on this computer. Use 0.0.0.0 with a port to let other computers in.
remote-turn-on = Turn on
remote-turn-off = Turn off
remote-url = Address for the other computer: { $url }
remote-cert-title = Certificate
remote-cert-body = The other computer checks it is talking to this one by this certificate. IbexWall makes it here, valid for a year.
remote-cert-fingerprint = Fingerprint. Check it on the other computer before trusting the certificate:
remote-cert-hosts = The address of THIS computer, as the other one will type it
remote-cert-hosts-help = The other computer connects to this address and checks it against the certificate, so use this computer's own IP or name, not the other computer's. For example: 192.168.1.20, mcp.home.example. Separate with commas.
remote-cert-make = Make the certificate
remote-cert-replace = Replace the certificate
remote-cert-never-shown = The private key is made when you apply the change. It is never shown, and it stays readable only by the MCP server.
detected-use = Use this suggestion
detected-review = Review the suggested change
scan-now = Scan now
scan-every = Repeat
scan-hourly = Every hour
scan-daily = Every day
scan-weekly = Every week
scan-schedule = Schedule
scan-check-again = Check again

nav-hardening = Hardening
hardening-title = Hardening
hardening-subtitle = Recommended settings from published security guides. See where each comes from and what it can break, choose, review and apply; every change can be undone.
hardening-count = { $applied } of { $total } recommended settings are already in place.
hardening-area-kernel = Kernel
hardening-area-memory = Memory
hardening-area-filesystem = Files and mounts
hardening-area-network = Network
hardening-status-applied = In place
hardening-applied-summary = { $count } already in place
hardening-status-open = Not applied
hardening-status-unknown = Not applicable here
hardening-risk-low = Low risk
hardening-risk-medium = Can affect some programs
hardening-risk-high = Can break things
hardening-breaks = May break:
hardening-sources = From:
hardening-more = More about this setting
hardening-applied = Applied. { $count } changes are in place.
hardening-undo = Undo all
hardening-undone = All changes were undone.
hardening-stopped = The change for { $plugin } did not stay, so the rest was not applied.
language-system = System language ({ $language })
nav-compliance = Compliance
compliance-title = Compliance
compliance-subtitle = Each framework's controls, checked against what this machine measures today.
compliance-profiles = Frameworks
compliance-empty = No compliance profiles are installed.
compliance-controls = { $count } controls
compliance-evaluated = Evaluated { $when }
compliance-doc = How it is explained
compliance-reevaluate = Re-evaluate
compliance-apply-missing = Apply what is missing ({ $count })
compliance-apply-note = Opens one review with every fix these controls offer. Nothing changes until you apply it there; controls with no one-click fix stay listed to do by hand.
compliance-attest = I confirm this holds
compliance-except = Record an exception
compliance-attest-help = Say who answers for this control and what holds. It is kept with the report and shown in it.
compliance-except-help = Say who accepts the risk and why. It ends on the date you choose and the control counts as excepted, never as compliant.
compliance-owner = Who answers for it
compliance-attest-text = What holds
compliance-except-text = Why it is accepted
compliance-expiry-required = Ends on (required)
compliance-expiry-optional = Ends on (optional)
compliance-save = Save
compliance-answer-invalid = Fill in who, the text, and a date that has not passed.
compliance-answer-expiry = An exception needs an end date.
compliance-needs-answer = A person must answer this one: no check measures it.
compliance-complete = { $percent }% of the controls hold
compliance-status-compliant = Compliant
compliance-status-non-compliant = Non-compliant
compliance-status-not-assessed = Not assessed
compliance-status-needs-attestation = Needs attestation
compliance-status-not-applicable = Not applicable
compliance-status-excepted = Excepted
compliance-not-certified = Compliance means the mapped technical controls hold, not a certification: certification comes from an independent audit.

## Organisation (managed mode)
nav-organisation = Organisation
org-title = Organisation
org-subtitle = What the organisation that manages this computer has set, and what it receives.
org-empty = No organisation policy is applied on this computer.
org-managed = Managed by your organisation
org-synced = The settings below come from a policy your organisation signed. They are applied locally; nothing is fetched from the internet.
org-notice = You can still see every change in History, and the locked settings keep working while you are offline.
org-rules = Locked settings
org-locked = Locked
org-whats-sent = What the organisation receives
org-sent = Sent in reports
org-sent-posture = Security score and protections
org-sent-findings = Open findings by severity
org-sent-versions = Versions of installed packages
org-sent-audit = Changes made and who made them
org-never = Never sent
org-never-browsing = Websites visited or DNS history
org-never-files = Your files or their names
org-never-screen = Your screen
org-never-keystrokes = What you type
settings-managed-title = Organisation
settings-managed-yes = An organisation manages this computer with a signed policy. Some settings are locked.
settings-managed-no = This computer is not managed by an organisation. If your company uses IbexWall, its administrator applies a signed policy, and this section and the Organisation screen then show what it sets.
settings-managed-open = Open the Organisation screen

## What is missing
missing-title = What some protections need
missing-body = These protections are on but need a program that is not installed. IbexWall installs nothing itself: copy a command and run it in a terminal. The card follows once the package database changes.
missing-copy = Copy the command
missing-copied = Copied

## First run
welcome-step = Step { $step } of { $total }
welcome-intro-title = Welcome to IbexWall
welcome-intro-body = IbexWall checks how this computer is protected and helps you change it: the firewall, secure DNS, updates, accounts and more. Every change is shown before it happens, and can be undone from History.
welcome-intro-password = Changes to the system need an administrator: your desktop asks for your password, and remembers it for a few minutes.
welcome-intro-admins = An administrator can let chosen accounts change IbexWall without a password, by adding them to the ibexwall-admins group. Nobody is in it unless someone adds them.
welcome-intro-local = Everything stays on this computer. IbexWall sends nothing anywhere.
welcome-check-title = A first check
welcome-check-body = IbexWall looks at the protections that are on and gives a score. It only reads; nothing is changed.
welcome-check-run = Check now
welcome-check-again = Check again
welcome-check-score = Your score is { $score } of 100. The Overview shows what would raise it.
welcome-protect-title = Turn on protections
welcome-protect-body = These protections read and warn; they change nothing until you ask. Choose the ones to turn on; your password is asked once.
welcome-protect-none = The recommended protections are already on.
welcome-protect-turn-on = Turn on the selected ones
welcome-protect-done = { $count ->
    [one] One protection was turned on.
   *[other] { $count } protections were turned on.
}
welcome-missing-title = What is missing
welcome-missing-body = Some protections need a program that is not installed. IbexWall installs nothing itself; here are the commands, if you want them. You can do this later from the Overview.
welcome-organisation-title = If an organisation manages this computer
welcome-organisation-body = At work, an administrator may manage IbexWall with a signed policy. Then some settings are locked, and Settings and the Organisation screen show what the organisation set and what it receives. At home, nothing changes.
welcome-nav = Welcome steps
welcome-back = Back
welcome-skip = Skip
welcome-next = Next
welcome-finish = Done
settings-welcome-title = Welcome
settings-welcome-body = See the first steps again: the check, the protections to turn on and what is missing.
settings-welcome-open = Show the welcome
settings-backup-title = Settings file
settings-backup-body = Save IbexWall's settings to a file, or read them from one. Importing never changes this computer: you review and apply on each screen.
settings-backup-export = Save to a file
settings-backup-saved = Saved to { $path }
settings-backup-choose = Choose a file to import
settings-backup-preview = What this file would change
settings-backup-same = The file matches this computer. There is nothing to import.
settings-backup-setting = { $plugin }: { $key }
settings-backup-plugin-on = { $plugin }: turn on
settings-backup-plugin-off = { $plugin }: turn off
settings-backup-locked = Locked by your organisation, kept as it is: { $key }
settings-backup-import = Import
settings-backup-done = Imported. Nothing on this computer changed yet: review each screen and apply what you want.
settings-backup-invalid = This file cannot be imported: { $reason }
settings-backup-too-large = This file is too large to be an IbexWall settings file.
settings-snapshots-title = System snapshots
settings-snapshots-body = Before a change that carries risk, IbexWall asks snapper for a system snapshot, and for another after it. If the first one fails, nothing is changed. Restoring is done with snapper.
settings-snapshots-unavailable = Not available on this computer: { $reason }
panel-system-snapshot = A system snapshot is taken first. If a snapshot fails, IbexWall stops there.
change-snapshot-failed = Nothing was changed: the system snapshot failed ({ $reason }). To apply without one, turn system snapshots off in Settings.
change-snapshot-failed-partial = The system snapshot failed ({ $reason }), so this change was not made. The ones before it are in place.
change-snapshot-after-failed = The change is in place, but the snapshot after it failed: { $reason }
history-snapshot = System snapshots { $pre } and { $post }
history-snapshot-open = System snapshot { $pre }, the one after it failed
dns-unsupported-title = Secure DNS cannot be applied on this computer yet
dns-unsupported-body = It works with systemd-resolved, or with NetworkManager writing /etc/resolv.conf, and this computer handles DNS another way. IbexWall does not switch that for you. The guide explains what is supported.
dns-unsupported-recheck = Check again
dns-stale-title = Undo the Secure DNS changes
dns-stale-body = The changes are still in place, including the block on unencrypted DNS if you chose it. In History, undo the Secure DNS changes, newest first. Then you can set it up again.
dns-stale-history = Open History
