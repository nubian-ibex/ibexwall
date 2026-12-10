app-name = IbexWall
app-tagline = Systemschutz
nav-label = Hauptnavigation
nav-overview = Übersicht
nav-plugins = Plugins
nav-posture = Systemzustand
nav-history = Verlauf
nav-settings = Einstellungen
sidebar-status-checking = Verbindung zum Dienst…
sidebar-status-active = Schutz aktiv
sidebar-status-running = Dienst läuft
sidebar-version = Version
sidebar-status-degraded = Dienst läuft eingeschränkt
sidebar-status-offline = Der Dienst antwortet nicht
sidebar-status-no-access = Kein Zugriff auf den Dienst
skip-to-content = Zum Inhalt springen

overview-title = Übersicht
overview-last-check = Letzte vollständige Prüfung { $when }
overview-never-checked = Es wurde noch keine Prüfung durchgeführt
overview-check-now = Jetzt prüfen
overview-checking = Prüfung läuft…
overview-status-protected = Ihr Computer ist geschützt
overview-status-attention = Ihr Computer kann besser geschützt werden
overview-status-unknown = Prüfen wir Ihren Computer
overview-badge-protected = Geschützt
overview-badge-attention = Achtung
overview-badge-unknown = Nicht geprüft
overview-summary =
    { $failed ->
        [0] Alle { $assessed } Prüfungen, die hier möglich sind, sind in Ordnung.
        [one] { $passed } von { $assessed } Prüfungen sind in Ordnung. Es gibt 1 Empfehlung, die das System sicherer macht.
       *[other] { $passed } von { $assessed } Prüfungen sind in Ordnung. Es gibt { $failed } Empfehlungen, die das System sicherer machen.
    }
overview-summary-unknown = Starten Sie eine Prüfung, um zu sehen, wie gut dieser Computer geschützt ist. Es wird nichts geändert.
overview-view-recommendation = Empfehlung ansehen
overview-view-all = Alle Schutzfunktionen ansehen
overview-run-first = Erste Prüfung starten
overview-protections = Schutzfunktionen
overview-recommendation = Empfehlung
overview-not-assessed =
    { $count ->
        [one] 1 Prüfung kann noch nicht bewertet werden.
       *[other] { $count } Prüfungen können noch nicht bewertet werden.
    }

trust-no-change = Ohne Ihre Zustimmung ändert sich nichts an Ihrem System
trust-undo = Jede Änderung lässt sich rückgängig machen
trust-open = Offener und überprüfbarer Code
trust-local = Ihre Daten bleiben auf diesem Computer

score-label = Wertung { $score } von 100
score-none = Noch keine Wertung
score-of = von 100

card-boot = Sicherer Start
card-disk = Verschlüsselte Festplatte
card-firewall = Firewall
card-confinement = Programmgrenzen
card-accounts = Administratorzugriff
card-ports = Netzwerkfreigabe
card-updates = Updates und Firmware
card-other = Weitere Prüfungen
card-state-ok = In Ordnung
card-state-attention = Achtung
card-state-unknown = Nicht bewertet
card-detail-checks = { $count } Prüfungen

outcome-pass = In Ordnung
outcome-fail = Achtung
outcome-not-applicable = Hier nicht zutreffend
outcome-not-assessed = Noch nicht bewertet

severity-info = Info
severity-low = Niedrig
severity-medium = Mittel
severity-high = Hoch
severity-critical = Kritisch

state-loading = Wird geladen…
state-empty-title = Noch nichts anzuzeigen
state-empty-body = Starten Sie eine Prüfung, dann erscheinen die Ergebnisse hier.
state-error-title = Der IbexWall-Dienst ist nicht erreichbar
state-error-body = Der Schutzdienst hat nicht geantwortet. Ihre Schutzfunktionen arbeiten weiter; dieses Fenster kann nur ihren Zustand nicht lesen.
state-denied-title = Berechtigung erforderlich
state-denied-body = Ihr Konto darf diese Informationen nicht lesen. Bitten Sie eine Administratorin oder einen Administrator, { $action } zu erlauben.
state-retry = Erneut versuchen

theme-label = Design
theme-system = Dem System folgen
theme-light = Hell
theme-dark = Dunkel
language-label = Sprache

plugins-title = Plugins
plugins-subtitle = Jede Schutzfunktion ist ein Plugin, das Sie ein- oder ausschalten können
plugins-kind-check = Nur lesend
plugins-kind-control = Ändert das System
plugins-kind-monitor = Überwacht
plugins-origin-official = Offiziell
plugins-origin-community = Community
plugins-origin-local = Lokal
plugins-enabled = Ein
plugins-disabled = Aus
plugins-detail = Details
plugins-close = Details schließen
plugins-permissions = Was dieses Plugin tun darf
plugins-permissions-write = Dateien unter { $paths } ändern
plugins-permissions-units = Dienste steuern: { $units }
plugins-permissions-sysctl = Kernel-Parameter setzen: { $keys }
plugins-permissions-exec = Programme ausführen: { $commands }
plugins-permissions-nft = Firewall-Regeln mit eigenem Präfix hinzufügen
plugins-permissions-none = Das System lesen; es kann nichts ändern
plugins-findings = Offene Befunde
plugins-no-findings = Keine offenen Befunde
plugins-locked = Von Ihrer Organisation festgelegt
plugins-incompatible = Mit diesem System nicht kompatibel

change-review = Prüfen und anwenden
change-review-hint = Noch ändert sich nichts: Sie prüfen zuerst die genauen Änderungen.
change-done = Angewendet: Diese Änderung ist in Kraft.
changebar-label = Änderungen bereit
changebar-title =
    { $count ->
        [one] 1 Änderung bereit
       *[other] { $count } Änderungen bereit
    }
changebar-note = Auf Ihrem System ändert sich nichts, bis Sie anwenden.
changebar-discard = Verwerfen
changebar-review = Prüfen und anwenden
panel-title-review = Änderungen prüfen
panel-title-applying = Wird angewendet
panel-title-keep = Behalten oder rückgängig
panel-title-done = Fertig
panel-step-review = Prüfen
panel-step-apply = Anwenden
panel-step-keep = Behalten
panel-steps-label = Schritte
panel-close = Schließen
panel-planning = Die genaue Liste der Änderungen wird vorbereitet…
panel-review-note = Das ist die genaue Liste dessen, was sich ändert. Es wurde noch nichts geändert.
panel-apply =
    { $count ->
        [one] 1 Änderung anwenden
       *[other] { $count } Änderungen anwenden
    }
panel-applying-note = Die Änderungen werden angewendet. Fragt das System nach einem Passwort, geben Sie es in dessen Fenster ein.
panel-keep-note = Die Änderungen sind aktiv. Funktioniert noch alles, behalten Sie sie; sonst machen Sie sie rückgängig.
panel-expired = Die Zeit ist abgelaufen, die Änderungen wurden daher rückgängig gemacht.
panel-stopped = Nichts wurde behalten.
applying = Wird angewendet…
confirm-title = Änderungen behalten?
plan-expires = Diese Vorschau läuft { $when } ab

may-affect-label = Was davon betroffen sein kann
may-affect-title = Davon betroffen sein kann
restore-point-note = Vor jeder Änderung wird ein Wiederherstellungspunkt ({ $point }) erstellt.

keep-changes-title = Änderungen behalten
keep-changes-prompt = Änderungen behalten? (noch { $seconds } s, danach werden sie automatisch rückgängig gemacht)
keep-changes = Änderungen behalten
undo-changes = Änderungen rückgängig machen

applied-committed = Änderungen angewendet
applied-rolled-back = Änderungen rückgängig gemacht
simulate-empty = Nichts zu ändern

posture-title = Systemzustand
posture-subtitle = Jede Prüfung, was sie bedeutet und wie viel sie zählt
posture-how-title = So berechnen wir die Wertung
posture-how-intro = Jede Prüfung hat ein Gewicht nach Schweregrad. Die Wertung ist die Summe der Gewichte der bestandenen Prüfungen, geteilt durch die Gewichte der Prüfungen, die auf diesem Computer zutreffen.
posture-how-weight = Gewicht
posture-how-outcome = Status
posture-how-na = Prüfungen, die hier nicht zutreffen, und Prüfungen, die noch nicht bewertet werden können, zählen weder für noch gegen die Wertung.
posture-recommendation = Empfehlung
posture-checks = Prüfungen
posture-ok-summary = Bereits geschützt ({ $count })
posture-open-findings = Offene Befunde ({ $count })
posture-filter-severity = Schweregrad
posture-filter-plugin = Bereich
posture-filter-all = Alle
posture-filter-count = { $count ->
    [one] 1 angezeigt
   *[other] { $count } angezeigt
}
posture-check-no-detail = Für diese Prüfung ist noch keine Erklärung gespeichert.
finding-fix-none = Keine Ein-Klick-Korrektur dafür: Die Erklärung oben sagt, was zu ändern ist.

history-title = Verlauf
history-rp-title = Wiederherstellungspunkte
history-rp-body = Eine Marke, zu der Sie zurückkehren: Alles, was IbexWall danach geändert hat, wird rückgängig gemacht, vom Neuesten abwärts.
history-rp-go = Zurück
history-rp-after = macht die danach gemachten Änderungen rückgängig
history-rp-plan = Wird gleich rückgängig gemacht
history-rp-plan-count =
    { $count ->
        [one] Zurück zu „{ $name }“ macht 1 Änderung rückgängig:
       *[other] Zurück zu „{ $name }“ macht { $count } Änderungen rückgängig, vom Neuesten abwärts:
    }
history-rp-name = Name
history-rp-name-hint = zum Beispiel vor-experiment
history-rp-create = Erstellen
history-rp-empty = Noch keine Punkte. Erstellen Sie einen, bevor Sie etwas Großes versuchen.
history-subtitle = Jede Änderung, wer sie genehmigt hat und was geschehen ist
history-actor-user = { $actor }
history-actor-system = IbexWall selbst
history-result-committed = Angewendet und behalten
history-result-rolled_back = Rückgängig gemacht
history-result-pending_confirm = Wartet auf Bestätigung
history-result-failed = Fehlgeschlagen (rückgängig gemacht)
history-empty-title = Es hat sich noch nichts geändert
history-empty-body = Wenn Sie eine Schutzfunktion anwenden, erscheint sie hier mit einer Möglichkeit, sie rückgängig zu machen.
history-undo = Diese Änderung rückgängig machen
history-view = Ansehen

settings-title = Einstellungen
settings-subtitle = Darstellung, Sprache und Einstellungsdatei

nav-dns = Sicheres DNS
dns-title = Sicheres DNS
dns-subtitle = DNS-Abfragen verschlüsseln sowie Tracker und schädliche Domains blockieren
dns-tabs-label = Einstellungen
dns-tab-provider = Anbieter
dns-tab-lists = Sperrlisten
dns-tab-protection = Schutz
dns-tab-own = Eigene Server
dns-tab-changed = Geändert, noch nicht angewendet
dns-unavailable-title = Sicheres DNS ist nicht verfügbar
dns-unavailable-body = Das Plugin für sicheres DNS ist auf diesem Computer nicht installiert.
dns-status-off = Sicheres DNS ist aus
dns-status-off-body = Ihr Computer sendet DNS-Abfragen über den eigenen Server des Netzwerks.
dns-status-pass = Ihre DNS-Abfragen sind verschlüsselt
dns-status-pass-body = Der lokale Resolver läuft und beantwortet Abfragen für diesen Computer.
dns-status-fail = Sicheres DNS ist an, funktioniert aber nicht
dns-status-fail-body = Der lokale Resolver antwortet nicht. Prüfen Sie die Einstellungen unten oder schalten Sie ihn aus.
dns-status-not_applicable = Sicheres DNS ist hier nicht anwendbar
dns-status-not_applicable-body = Dieses System verwendet nicht die Konfiguration, mit der sicheres DNS arbeitet.
dns-status-not_assessed = Dieses System kann noch nicht geprüft werden
dns-status-not_assessed-body = Sicheres DNS arbeitet mit systemd-resolved oder NetworkManager. Andere Konfigurationen werden noch nicht unterstützt.
dns-status-unknown = Wird geprüft
dns-status-unknown-body = Das Ergebnis erscheint nach der nächsten Prüfung.
dns-status-stale = Ihre DNS-Abfragen sind möglicherweise blockiert
dns-status-stale-body = Sicheres DNS wurde für eine DNS-Konfiguration angewendet, die dieser Computer nicht mehr verwendet.
dns-provider = Anbieter
dns-provider-quad9 = Quad9
dns-provider-quad9-logs = speichert keine IP-Adressen von Nutzern
dns-provider-cloudflare = Cloudflare
dns-provider-cloudflare-logs = kürzt IP-Adressen und löscht sie innerhalb von 25 Stunden
dns-jurisdiction = Rechtsraum: { $code }
dns-transport = Wie Abfragen verschlüsselt werden
dns-transport-tls = DNS over TLS (empfohlen)
dns-transport-https = DNS over HTTPS
dns-transport-h3 = DNS over HTTPS (HTTP/3)
dns-transport-quic = DNS over QUIC
dns-list = Sperrliste
dns-list-none = Keine
dns-list-hagezi-light = HaGeZi Light (wenigste Sperren)
dns-list-hagezi-normal = HaGeZi Normal
dns-list-hagezi-pro = HaGeZi Pro (von den Autoren empfohlen)
dns-list-hagezi-pro-plus = HaGeZi Pro++ (mehr Sperren)
dns-list-hagezi-ultimate = HaGeZi Ultimate (kann Websites beeinträchtigen)
dns-list-oisd-small = OISD small
dns-list-oisd-big = OISD big
dns-list-stevenblack = StevenBlack unified hosts
dns-enforcement = Unverschlüsseltes DNS ablehnen
dns-enforcement-body = Programme können keine einfachen DNS- oder DoT-Abfragen am sicheren DNS vorbei senden.
dns-block-doh = Browser am Umgehen hindern
dns-block-doh-body = Bittet Firefox, sein eigenes DNS ausgeschaltet zu lassen. Browser-Einstellungen werden nie ohne Ihre Zustimmung geändert.

change-failed-title = IbexWall konnte nicht fortfahren
change-failed-other = Die Anfrage ist fehlgeschlagen. Es wurde nichts geändert.
change-waiting = Warte auf Autorisierung. Wenn das System nach Ihrem Passwort fragt, geben Sie es im Dialog ein.
notice-dismiss = Schließen
checks-failed = Nicht geprüft werden konnte: { $names }. Die dafür angezeigten Ergebnisse sind möglicherweise veraltet.
auth-refused = Die Änderung wurde nicht autorisiert. Sie braucht einen Administrator dieses Computers.
auth-required = Diese Änderung braucht das Passwort eines Administrators.
auth-no-agent = Diese Änderung braucht ein Passwort, aber es konnte kein Passwortdialog angezeigt werden. Öffnen Sie IbexWall aus Ihrer Desktop-Sitzung oder verwenden Sie sudo ibexctl in einem Terminal.
change-locked = Diese Einstellung ist von Ihrer Verwaltung gesperrt.
change-unreachable = Der IbexWall-Dienst antwortet nicht. Es wurde nichts geändert.

dns-browser-policy = Das eigene verschlüsselte DNS jedes Browsers ausschalten
dns-browser-policy-body = Mit Ihrer Zustimmung wird die Browser-Richtlinie geschrieben, die Firefox, Chrome, Chromium, Brave und Edge daran hindert, eigene DoH-Server zu verwenden. Es werden nur Browser angepasst, die auf diesem Computer installiert sind, und das Rückgängigmachen entfernt die Richtlinie.

dns-provider-adguard = AdGuard DNS
dns-provider-adguard-logs = verarbeitet keine personenbezogenen Daten, nur allgemeine Nutzungsstatistiken
dns-provider-dns4eu = DNS4EU (schützend)
dns-provider-dns4eu-logs = siehe die Datenschutzdokumentation des Anbieters

dns-counters-title = Seit dem Start des Resolvers
dns-counter-blocked-list = Von der Liste blockierte Domains
dns-counter-blocked-doh = Versuche, andere DoH-Server zu erreichen
dns-counter-forwarded = Verschlüsselt weitergeleitete Abfragen
dns-counter-errors = Fehler beim Upstream
dns-counters-updated = Aktualisiert { $when }.
dns-counters-not-running = Der Resolver meldet derzeit nichts.
dns-counters-privacy = Es werden nur Zahlen gezählt. IbexWall speichert nicht, welche Domains Sie abfragen.

nav-apps = Apps und Netzwerk
apps-title = Apps und Netzwerk
apps-subtitle = Sehen Sie, welche Programme das Internet nutzen und wohin sie sich verbinden.
apps-mode-allow = Erlauben
apps-mode-allow-body = Freier Zugriff auf das Internet.
apps-mode-monitor = Überwachen
apps-mode-monitor-body = Freier Zugriff, aber alles wird aufgezeichnet.
apps-mode-ask = Fragen
apps-mode-ask-body = Sie entscheiden bei jedem neuen Ziel.
apps-mode-block = Blockieren
apps-mode-block-body = Kein Zugriff auf das Internet.
apps-mode-unavailable = Nicht verfügbar, solange der Verbindungsmonitor aus ist oder der Kernel die Programmverfolgung verweigert.
apps-mode-unavailable-container = Fragen kann die Verbindungen eines Containers nicht anhalten. Erlauben oder blockieren Sie ihn stattdessen.
apps-mode-failed = Der Modus konnte nicht geändert werden. Versuchen Sie es erneut.
apps-mode-group = Netzwerkmodus für { $app }
apps-monitor-running = Der Verbindungsmonitor läuft.
apps-monitor-limited = Der Verbindungsmonitor läuft mit einer Einschränkung: { $reason }
apps-monitor-limited-body = Mit dieser Einschränkung können Regeln für ein Programm (Fragen, Blockieren) auf seine Verbindungen nicht wirken: sie bleiben auf Überwachen. Weiterhin funktioniert: die Liste, die Summen und Regeln nach cgroup, etwa die von Flatpak. Die Einschränkung kommt aus einer Einstellung des Systems selbst; siehe den Leitfaden zur Fehlersuche.
apps-monitor-off = Der Verbindungsmonitor ist aus: { $reason }
apps-monitor-off-body = Apps und Ziele erscheinen hier, sobald er läuft. Solange er aus ist, wird nichts blockiert.
apps-monitor-turn-on = Verbindungsmonitor einschalten
apps-search = Apps suchen
apps-filters = Apps filtern
apps-filter-all = Alle · { $count }
apps-filter-active = Jetzt verbunden · { $count }
apps-filter-new = Neu · { $count }
apps-list-label = Apps
apps-empty-title = Noch keine Apps gesehen
apps-empty-body = Programme erscheinen hier nach ihrer ersten Verbindung.
apps-none-match = Keine App passt zu Ihrer Suche.
apps-kind-flatpak = Flatpak
apps-kind-snap = Snap
apps-kind-desktop_app = App
apps-kind-system_service = Systemdienst
apps-kind-container = Container
apps-kind-cli = Programm
apps-kind-unknown = Unbekannt
apps-new-badge = Neu
apps-summary =
    { $destinations ->
        [one] 1 Ziel
       *[other] { $destinations } Ziele
    } · { $connections ->
        [one] 1 Verbindung
       *[other] { $connections } Verbindungen
    }
apps-last-activity = Letzte Aktivität { $when }
apps-select = Details für { $app } anzeigen
apps-details-title = Details
apps-details-hint = Wählen Sie eine App, um zu sehen, wohin sie sich verbindet.
apps-package = Paket: { $name }
apps-exe = Programmdatei: { $path }
apps-first-seen = Erstmals gesehen { $when }
apps-where = Wohin sie sich verbindet
apps-no-destinations = Noch keine Ziele aufgezeichnet.
apps-no-domain = keine Domain bekannt
apps-port = Port { $port }
apps-times =
    { $count ->
        [one] 1 Mal
       *[other] { $count } Mal
    }
apps-block-title = Netzwerkzugriff dieser App sperren
apps-block-body = Flatpak startet diese App ohne Netzwerkzugriff. Sie können das im Verlauf rückgängig machen.
apps-block-scope = Funktioniert für Flatpak-Apps, die systemweit installiert sind. Apps, die für einen einzelnen Benutzer installiert sind, können von hier aus nicht geändert werden.
apps-block-start = Netzwerkzugriff blockieren
apps-block-enable-failed = Das Flatpak-Netzwerk-Plugin konnte nicht eingeschaltet werden.
apps-block-unavailable = Blockieren ist auf diesem System nicht verfügbar.
apps-block-other = Das Blockieren einzelner Apps kommt in einer späteren Version zusammen mit der Firewall.
apps-volume = { $size } in 24 Std.
apps-traffic-title = Nutzung in den letzten 24 Stunden
apps-traffic-label = Von dieser App in den letzten 24 Stunden empfangene und gesendete Daten, alle 15 Minuten
apps-traffic-received = Empfangen { $size }
apps-traffic-sent = Gesendet { $size }
apps-traffic-none = In den letzten 24 Stunden wurde nichts gezählt.
apps-traffic-from = Vor 24 Stunden
apps-traffic-now = Jetzt
apps-traffic-note = Zählt, was das Netzwerk durchquert, einschließlich Kopfdaten, wie ein Netzwerkzähler. Verbindungen, die eine App annimmt, und Verkehr innerhalb dieses Computers werden nicht gezählt.
apps-privacy = Alles hier Gezeigte bleibt auf diesem Computer. Gespeichert werden nur Anzahlen, Zeiten und Bytesummen, nie, was gesendet wurde.

nav-firewall = Firewall
firewall-title = Firewall
firewall-subtitle = Legen Sie fest, wer diesen Computer erreichen darf, über die Firewall, die Ihr System bereits verwendet.
firewall-manager = Verwaltet von { $manager }
firewall-manager-firewalld = firewalld
firewall-manager-ufw = ufw
firewall-manager-nftables = Eigener Schutz von IbexWall
firewall-status-active = Die Firewall ist an
firewall-status-inactive = Die Firewall ist aus
firewall-status-unknown = Der Zustand der Firewall ist unbekannt
firewall-switch-on = Die Firewall ist an: ausschalten
firewall-switch-off = Die Firewall ist aus: einschalten
firewall-own-off-hint = Das ist der eigene Schutz von IbexWall. Um ihn auszuschalten, machen Sie im Verlauf die Änderung rückgängig, die ihn eingeschaltet hat.
firewall-zone = Zone: { $zone }
firewall-inactive-body = Nichts filtert Verbindungen, die von anderen Computern hereinkommen.
firewall-enable-body = Verbindungen von anderen Computern werden abgelehnt, außer solchen, die Sie selbst gestartet haben, lokalem Verkehr, der Netzwerkeinrichtung und den Diensten, die gerade lauschen, damit Ihre aktuelle Sitzung weiter funktioniert. Container- und VPN-Schnittstellen bleiben unberührt.
firewall-enable-keep = Lauschende Dienste weiterhin erreichbar lassen
firewall-turn-on-body = { $manager } ist installiert, aber ausgeschaltet, also filtert nichts, was hereinkommt. IbexWall kann es über { $manager } selbst einschalten; die Dienste, die gerade lauschen, bleiben erreichbar, damit Ihre aktuelle Sitzung weiterläuft, und Sie haben einen Moment, die Änderung zu behalten oder rückgängig zu machen.
firewall-allowed-ports = Erlaubte Ports
firewall-allowed-services = Erlaubte Dienste
firewall-none = Keine
firewall-allowed-summary = Bereits erlaubt ({ $count })
firewall-remove = { $what } entfernen
firewall-add-title = Einen Port erlauben
firewall-port = Port
firewall-protocol = Protokoll
firewall-allow = Diesen Port erlauben
firewall-port-invalid = Geben Sie einen Port zwischen 1 und 65535 ein.
firewall-forms-off = Schalten Sie zuerst die Firewall ein (die Karte oben): bis dahin gibt es nichts, wozu ein Port hinzugefügt werden könnte.
firewall-port-covered = { $port } ist durch diese Regel schon erlaubt: { $rule }. Es braucht keine eigene Regel.
firewall-service-title = Einen Dienst erlauben
firewall-service-name = Dienstname
firewall-service-allow = Diesen Dienst erlauben
firewall-service-invalid = Verwenden Sie Buchstaben, Ziffern, Bindestriche und Unterstriche.
firewall-listening-title = Lauscht auf jeder Adresse
firewall-listening-body = Diese Programme nehmen Verbindungen auf allen Netzwerkschnittstellen an. Ports ohne eigene Regel können trotzdem über einen Dienst oder eine Standardregel erreichbar sein.
firewall-other-title = Regeln, die gelesen, aber nicht bearbeitet werden
firewall-profiles-title = Netzwerkprofil
firewall-profiles-body = Ein Profil bestimmt, wie viel von diesem Computer ein Netzwerk sehen darf.
firewall-profile-home = Zuhause
firewall-profile-home-body = Andere Geräte zu Hause dürfen freigegebene Dienste erreichen.
firewall-profile-work = Arbeit
firewall-profile-work-body = Die Regeln eines Arbeitsplatznetzwerks.
firewall-profile-public = Öffentlich
firewall-profile-public-body = Ein Netzwerk, das Sie nicht kontrollieren: Nur das, was Sie gewählt haben, ist offen.
firewall-profile-travel = Unterwegs
firewall-profile-travel-body = Nichts kommt ungefragt herein. SSH ist ebenfalls geschlossen.
firewall-profile-unavailable = Profile benötigen firewalld.
firewall-profile-apply = Zu { $profile } wechseln
firewall-networks-title = Netzwerke
firewall-network-suggestion = Vorgeschlagenes Profil: { $profile }
firewall-kind-wired = Kabelgebunden
firewall-kind-wifi_secured = WLAN mit Passwort
firewall-kind-wifi_open = Offenes WLAN
firewall-kind-other = Andere
firewall-warning-open-network = Dieses Netzwerk ist offen: Jeder in der Nähe kann beitreten. „Unterwegs“ hält alles geschlossen.
firewall-warning-unknown-network = IbexWall kennt diese Art von Netzwerk nicht. „Unterwegs“ hält alles geschlossen.

prompt-title = { $app } möchte auf das Internet zugreifen
prompt-destination = Ziel
prompt-program = Programm
prompt-address = Adresse
prompt-allow = Erlauben
prompt-block = Blockieren
prompt-scope-label = Diese Entscheidung merken
prompt-scope-always = Immer, für diese App
prompt-scope-destination = Nur für dieses Ziel
prompt-scope-once = Nur dieses Mal
prompt-countdown = Keine Antwort in { $seconds } s, die Verbindung wird zugelassen.
prompt-more = { $count } weitere warten
prompt-failed = Die Antwort konnte nicht gesendet werden. Sie ist möglicherweise abgelaufen.
risk-reboot-to-revert = Dies lässt sich erst nach einem Neustart des Computers rückgängig machen. Das Rückgängigmachen im Verlauf stellt es nicht wieder her.

nav-assistant = Assistent
assistant-title = KI-Assistent
assistant-subtitle = Änderungen, die ein KI-Assistent vorgeschlagen hat und die auf Ihre Entscheidung warten
assistant-promise-title = Was ein Assistent tun kann und was nicht
assistant-promise-propose = Er kann Ihren Sicherheitsstatus lesen und Änderungen vorschlagen. Er kann nichts anwenden, genehmigen oder rückgängig machen.
assistant-promise-log = Alles, was er tut, wird in einem Protokoll festgehalten, das erkennen lässt, ob eine Zeile entfernt wurde.
assistant-promise-undo = Jede Änderung, die Sie genehmigen, lässt sich im Verlauf rückgängig machen. Änderungen, die sich nicht rückgängig machen lassen, werden nie angenommen.
assistant-pending-title = Warten auf Sie ({ $count })
assistant-decided-title = Entschieden
assistant-empty-title = Noch keine Vorschläge
assistant-empty-body = Wenn ein von Ihnen verbundener Assistent eine Änderung vorschlägt, erscheint sie hier. Nichts wird angewendet, bevor Sie es genehmigen.
assistant-from = Vorgeschlagen von { $client } (eine KI)
assistant-would-do = Was sich ändern würde
assistant-says = Von der KI geschrieben, nicht von IbexWall geprüft
assistant-reversible-immediate = Kann sofort rückgängig gemacht werden
assistant-reversible-reboot = Kann nach einem Neustart rückgängig gemacht werden
assistant-confirm-needed = Nach dem Anwenden haben Sie einige Sekunden Zeit, es zu bestätigen.
assistant-approve = Genehmigen und anwenden
assistant-reject = Ablehnen
assistant-status-pending = Wartet
assistant-status-approved = Genehmigt
assistant-status-rejected = Abgelehnt
assistant-status-expired = Abgelaufen
assistant-stale = Der Plan hat sich seit dem Vorschlag geändert, daher wurde nichts angewendet. Bitten Sie den Assistenten, ihn erneut vorzuschlagen.
assistant-failed = Die Entscheidung konnte nicht gesendet werden. Der Vorschlag ist möglicherweise abgelaufen.

dns-own-title = Ihre eigenen DNS-Server
dns-own-body = Verwenden Sie einen Resolver, dem Sie vertrauen oder den Sie verwenden müssen: Ihren Router, den Server Ihres Unternehmens oder den Ihres VPN. Abfragen für alles andere bleiben verschlüsselt.
dns-network-title = Ihr Netzwerk bietet DNS-Server an
dns-network-body = Sicheres DNS verwendet diese nicht von selbst, daher geschieht mit Ihren Abfragen nichts, bis Sie sich entscheiden.
dns-network-use = { $address } verwenden
dns-plain-warning = Abfragen, die an { $servers } geleitet werden, gehen unverschlüsselt an diesen lokalen Server; jeder in diesem Netzwerk kann sie lesen.
dns-own-enable = Meine eigenen Server statt eines Anbieters verwenden
dns-own-primary = Erster Server (IP-Adresse)
dns-own-secondary = Zweiter Server, wird verwendet, wenn der erste nicht antwortet (optional)
dns-own-transport = Wie er erreicht wird
dns-own-plain = Ohne Verschlüsselung (nur lokales Netzwerk)
dns-own-tls = Verschlüsselt (DNS over TLS)
dns-own-name = Name im Zertifikat des Servers
dns-own-order = Der erste Server antwortet; der zweite übernimmt, wenn er nicht kann.
dns-own-split-title = Interne Domains
dns-own-split-body = Namen unter diesen Domains (zum Beispiel die Ihres Unternehmens) gehen an einen anderen lokalen Server; alles andere nutzt die Server oben.
dns-own-domains = Domains, durch Kommas getrennt
dns-own-route = Server für diese Domains (IP-Adresse)
dns-own-problem-primary = Geben Sie den ersten Server ein.
dns-own-problem-address = Eine der Adressen ist keine gültige IP-Adresse.
dns-own-problem-public-plain = Unverschlüsseltes DNS ist nur für Adressen in Ihrem eigenen Netzwerk erlaubt. Verwenden Sie für öffentliche Server die verschlüsselte Option.
dns-own-problem-name = Ein verschlüsselter Server benötigt den Namen in seinem Zertifikat.
dns-own-problem-domain = Eine der Domains ist ungültig.
dns-own-problem-route = Geben Sie den Server für die internen Domains ein.
dns-own-problem-route-server = Der Server für interne Domains muss eine Adresse in Ihrem eigenen Netzwerk sein.

connect-title = Eine KI verbinden
connect-body = Wählen Sie das Programm, das Sie verwenden, fügen Sie den folgenden Text in dessen Einstellungen ein und legen Sie dann fest, was es tun darf. Die KI liest Ihren Sicherheitsstatus; sie kann nie von sich aus eine Änderung anwenden.
connect-client = Programm
connect-client-claude-code = Claude Code
connect-client-opencode = OpenCode
connect-client-vscode = VS Code
connect-client-cursor = Cursor
connect-client-gemini-cli = Gemini CLI
connect-card-remote = Auf diesem Computer oder im Netzwerk
connect-card-local = Nur auf diesem Computer
connect-paste = Fügen Sie dies in { $where } ein:
connect-copy = Kopieren
connect-copied = Kopiert
connect-allow-title = Was sie tun darf
connect-allow-body = Ohne eine Auswahl hier kann eine KI nur Ihre Wertung und Ihre Befunde lesen.
connect-preset = Erlaubt
connect-preset-read = Nur lesen
connect-preset-plan = Lesen und planen
connect-preset-propose = Lesen, planen und Änderungen vorschlagen
connect-preset-read-body = Sie sieht Ihre Wertung, Ihre Befunde und aktuelle Ereignisse, sonst nichts.
connect-preset-plan-body = Sie kann Ihnen auch zeigen, was eine Änderung bewirken würde, ohne sie vorzunehmen.
connect-preset-propose-body = Sie kann außerdem hier einen Vorschlag hinterlassen, den Sie genehmigen oder ablehnen. Sie entscheiden; sie wendet nie etwas an.
remote-title = IbexWall von einem anderen Computer aus erreichen
remote-body = Standardmäßig aus. Wenn eingeschaltet, kann sich eine KI auf einem anderen Rechner über eine verschlüsselte Verbindung verbinden, aber nur mit einem Schlüssel, den Sie hier erstellen.
remote-on = Ein, lauscht auf { $listen }
remote-off = Aus
remote-tokens-title = Schlüssel
remote-tokens-none = Noch keine Schlüssel.
remote-expires = läuft ab am { $day }
remote-no-expiry = läuft nicht ab
remote-revoke = Entfernen
remote-revoke-body = Wird ein Schlüssel entfernt, funktioniert er sofort nicht mehr. Prüfen Sie die Änderung unten.
remote-new-title = Einen Schlüssel erstellen
remote-new-name = Wofür er gedacht ist
remote-new-expires = Funktioniert nicht mehr ab
remote-new-secret = Ihr eigenes Geheimnis (optional)
remote-new-secret-help = Lassen Sie das Feld leer, damit ein starkes Geheimnis für Sie erzeugt wird. Wenn Sie selbst eines wählen, verwenden Sie mindestens 24 Buchstaben, Ziffern, - oder _ mit viel Abwechslung.
remote-new-make = Schlüssel erstellen
remote-new-failed = Der Schlüssel konnte nicht erstellt werden. Prüfen Sie den Namen und das Geheimnis.
remote-token-once = Kopieren Sie diesen Schlüssel jetzt. Er wird nicht noch einmal angezeigt, und IbexWall behält nur einen Fingerabdruck davon.
remote-token-env = Bewahren Sie ihn auf dem anderen Computer in der Umgebungsvariablen IBEXWALL_MCP_TOKEN auf, nie in einer Datei, die Sie teilen.
remote-token-review = Prüfen Sie die Änderung unten, um diesen Schlüssel zuzulassen.
remote-switch-title = Ein- oder ausschalten
remote-tls = Es spricht nur verschlüsselt (TLS). Erstellen Sie zuerst das Zertifikat oben.
remote-listen = Lauschen auf
remote-listen-help = 127.0.0.1 hält es auf diesem Computer. Verwenden Sie 0.0.0.0 mit einem Port, um andere Computer hereinzulassen.
remote-turn-on = Einschalten
remote-turn-off = Ausschalten
remote-url = Adresse für den anderen Computer: { $url }
remote-cert-title = Zertifikat
remote-cert-body = Der andere Computer prüft anhand dieses Zertifikats, ob er mit diesem Computer spricht. IbexWall erstellt es hier, ein Jahr lang gültig.
remote-cert-fingerprint = Fingerabdruck. Prüfen Sie ihn auf dem anderen Computer, bevor Sie dem Zertifikat vertrauen:
remote-cert-hosts = Die Adresse DIESES Computers, wie der andere sie eintippt
remote-cert-hosts-help = Der andere Computer verbindet sich mit dieser Adresse und prüft sie am Zertifikat; verwenden Sie die IP oder den Namen dieses Computers, nicht den des anderen. Zum Beispiel: 192.168.1.20, mcp.zuhause.example. Mit Kommas trennen.
remote-cert-make = Zertifikat erstellen
remote-cert-replace = Zertifikat ersetzen
remote-cert-never-shown = Der private Schlüssel wird erstellt, wenn Sie die Änderung anwenden. Er wird nie angezeigt und bleibt nur für den MCP-Server lesbar.
detected-use = Diesen Vorschlag verwenden
detected-review = Vorgeschlagene Änderung prüfen
scan-now = Jetzt prüfen
scan-every = Wiederholen
scan-hourly = Stündlich
scan-daily = Täglich
scan-weekly = Wöchentlich
scan-schedule = Planen
scan-check-again = Erneut prüfen

nav-hardening = Härtung
hardening-title = Härtung
hardening-subtitle = Empfohlene Einstellungen aus veröffentlichten Sicherheitsleitfäden. Sehen Sie, woher jede stammt und was sie beeinträchtigen kann, wählen, prüfen und wenden Sie an; jede Änderung lässt sich rückgängig machen.
hardening-count = { $applied } von { $total } empfohlenen Einstellungen sind bereits aktiv.
hardening-area-kernel = Kernel
hardening-area-memory = Speicher
hardening-area-filesystem = Dateien und Einhängepunkte
hardening-area-network = Netzwerk
hardening-status-applied = Aktiv
hardening-applied-summary = { $count } bereits umgesetzt
hardening-status-open = Nicht angewendet
hardening-status-unknown = Hier nicht anwendbar
hardening-risk-low = Geringes Risiko
hardening-risk-medium = Kann einige Programme beeinträchtigen
hardening-risk-high = Kann Dinge beschädigen
hardening-breaks = Kann beeinträchtigen:
hardening-sources = Quellen:
hardening-more = Mehr zu dieser Einstellung
hardening-applied = Angewendet. { $count } Änderungen sind aktiv.
hardening-undo = Alle rückgängig machen
hardening-undone = Alle Änderungen wurden rückgängig gemacht.
hardening-stopped = Die Änderung für { $plugin } ist nicht erhalten geblieben, daher wurde der Rest nicht angewendet.
language-system = Systemsprache ({ $language })
nav-compliance = Konformität
compliance-title = Konformität
compliance-subtitle = Die Kontrollen jedes Rahmens, geprüft gegen das, was diese Maschine heute misst.
compliance-profiles = Rahmen
compliance-empty = Keine Konformitätsprofile installiert.
compliance-controls = { $count } Kontrollen
compliance-evaluated = Bewertet { $when }
compliance-doc = Wo es erklärt wird
compliance-reevaluate = Neu bewerten
compliance-apply-missing = Fehlendes anwenden ({ $count })
compliance-apply-note = Öffnet eine Prüfung mit allen Korrekturen, die diese Kontrollen anbieten. Nichts ändert sich, bevor Sie sie anwenden; Kontrollen ohne Ein-Klick-Korrektur bleiben zum Selbermachen aufgelistet.
compliance-attest = Ich bestätige, dass dies gilt
compliance-except = Ausnahme erfassen
compliance-attest-help = Sagen Sie, wer für diese Kontrolle einsteht und was gilt. Es wird mit dem Bericht gespeichert und darin gezeigt.
compliance-except-help = Sagen Sie, wer das Risiko trägt und warum. Sie endet am gewählten Tag, und die Kontrolle zählt als Ausnahme, nie als erfüllt.
compliance-owner = Wer einsteht
compliance-attest-text = Was gilt
compliance-except-text = Warum es akzeptiert wird
compliance-expiry-required = Endet am (Pflicht)
compliance-expiry-optional = Endet am (optional)
compliance-save = Speichern
compliance-answer-invalid = Tragen Sie wer, den Text und ein noch nicht vergangenes Datum ein.
compliance-answer-expiry = Eine Ausnahme braucht ein Enddatum.
compliance-needs-answer = Eine Person muss dies beantworten: keine Prüfung misst es.
compliance-complete = { $percent }% der Kontrollen sind in Ordnung
compliance-status-compliant = Konform
compliance-status-non-compliant = Nicht konform
compliance-status-not-assessed = Nicht bewertet
compliance-status-needs-attestation = Bestätigung erforderlich
compliance-status-not-applicable = Nicht anwendbar
compliance-status-excepted = Mit Ausnahme
compliance-not-certified = Konformität bedeutet, dass die zugeordneten technischen Kontrollen gelten, keine Zertifizierung: die Zertifizierung kommt aus einer unabhängigen Prüfung.

## Organisation (managed mode)
nav-organisation = Verwaltung
org-title = Verwaltung
org-subtitle = Was die Stelle, die diesen Computer verwaltet, festgelegt hat und was sie erhält.
org-empty = Auf diesem Computer ist keine Verwaltungsrichtlinie angewendet.
org-managed = Von Ihrer Verwaltung betreut
org-synced = Die folgenden Einstellungen stammen aus einer von Ihrer Verwaltung signierten Richtlinie. Sie werden lokal angewendet; nichts wird aus dem Internet geladen.
org-notice = Sie sehen weiterhin jede Änderung im Verlauf, und die gesperrten Einstellungen gelten auch offline.
org-rules = Gesperrte Einstellungen
org-locked = Gesperrt
org-whats-sent = Was die Verwaltung erhält
org-sent = In Berichten gesendet
org-sent-posture = Sicherheitswert und Schutzfunktionen
org-sent-findings = Offene Befunde nach Schweregrad
org-sent-versions = Versionen der installierten Pakete
org-sent-audit = Vorgenommene Änderungen und wer sie vorgenommen hat
org-never = Nie gesendet
org-never-browsing = Besuchte Websites oder DNS-Verlauf
org-never-files = Ihre Dateien oder deren Namen
org-never-screen = Ihr Bildschirm
org-never-keystrokes = Was Sie tippen
settings-managed-title = Verwaltung
settings-managed-yes = Dieser Computer wird mit einer signierten Richtlinie verwaltet. Einige Einstellungen sind gesperrt.
settings-managed-no = Dieser Computer wird nicht zentral verwaltet. Wenn Ihr Unternehmen IbexWall nutzt, wendet dessen Administrator eine signierte Richtlinie an; dann zeigen dieser Abschnitt und der Bildschirm Verwaltung, was sie festlegt.
settings-managed-open = Bildschirm Verwaltung öffnen

## What is missing
missing-title = Was einige Schutzfunktionen brauchen
missing-body = Diese Schutzfunktionen sind an und brauchen ein Programm, das nicht installiert ist. IbexWall installiert nichts: kopieren Sie den Befehl und führen Sie ihn in einem Terminal aus. Die Karte folgt, sobald sich die Paketdatenbank ändert.
missing-copy = Befehl kopieren
missing-copied = Kopiert

## First run
welcome-step = Schritt { $step } von { $total }
welcome-intro-title = Willkommen bei IbexWall
welcome-intro-body = IbexWall prüft, wie dieser Computer geschützt ist, und hilft Ihnen, das zu ändern: die Firewall, sicheres DNS, Updates, Konten und mehr. Jede Änderung wird gezeigt, bevor sie geschieht, und lässt sich im Verlauf rückgängig machen.
welcome-intro-password = Änderungen am System brauchen einen Administrator: Ihr Desktop fragt nach Ihrem Passwort und merkt es sich einige Minuten.
welcome-intro-admins = Ein Administrator kann ausgewählten Konten erlauben, IbexWall ohne Passwort zu ändern, indem er sie zur Gruppe ibexwall-admins hinzufügt. Niemand ist darin, bis jemand hinzugefügt wird.
welcome-intro-local = Alles bleibt auf diesem Computer. IbexWall sendet nichts irgendwohin.
welcome-check-title = Eine erste Prüfung
welcome-check-body = IbexWall sieht sich die eingeschalteten Schutzfunktionen an und vergibt einen Wert. Es liest nur; nichts wird geändert.
welcome-check-run = Jetzt prüfen
welcome-check-again = Erneut prüfen
welcome-check-score = Ihr Wert ist { $score } von 100. Die Übersicht zeigt, was ihn erhöhen würde.
welcome-protect-title = Schutzfunktionen einschalten
welcome-protect-body = Diese Schutzfunktionen lesen und warnen; sie ändern nichts, bis Sie es verlangen. Wählen Sie aus, welche eingeschaltet werden; Ihr Passwort wird einmal abgefragt.
welcome-protect-none = Die empfohlenen Schutzfunktionen sind schon eingeschaltet.
welcome-protect-turn-on = Ausgewählte einschalten
welcome-protect-done = { $count ->
    [one] Eine Schutzfunktion wurde eingeschaltet.
   *[other] { $count } Schutzfunktionen wurden eingeschaltet.
}
welcome-missing-title = Was fehlt
welcome-missing-body = Einige Schutzfunktionen brauchen ein Programm, das nicht installiert ist. IbexWall installiert selbst nichts; hier sind die Befehle, falls Sie sie möchten. Sie können das auch später in der Übersicht tun.
welcome-organisation-title = Wenn dieser Computer zentral verwaltet wird
welcome-organisation-body = Bei der Arbeit kann ein Administrator IbexWall mit einer signierten Richtlinie verwalten. Dann sind einige Einstellungen gesperrt, und die Einstellungen und der Bildschirm Verwaltung zeigen, was festgelegt wurde und was gesendet wird. Zu Hause ändert sich nichts.
welcome-nav = Willkommensschritte
welcome-back = Zurück
welcome-skip = Überspringen
welcome-next = Weiter
welcome-finish = Fertig
settings-welcome-title = Willkommen
settings-welcome-body = Die ersten Schritte noch einmal ansehen: die Prüfung, die einzuschaltenden Schutzfunktionen und was fehlt.
settings-welcome-open = Willkommen anzeigen
settings-backup-title = Einstellungsdatei
settings-backup-body = Speichern Sie die Einstellungen von IbexWall in einer Datei oder lesen Sie sie aus einer Datei. Ein Import ändert diesen Computer nie: Sie prüfen und wenden auf jeder Seite an.
settings-backup-export = In Datei speichern
settings-backup-saved = Gespeichert unter { $path }
settings-backup-choose = Datei zum Importieren wählen
settings-backup-preview = Was diese Datei ändern würde
settings-backup-same = Die Datei entspricht diesem Computer. Es gibt nichts zu importieren.
settings-backup-setting = { $plugin }: { $key }
settings-backup-plugin-on = { $plugin }: einschalten
settings-backup-plugin-off = { $plugin }: ausschalten
settings-backup-locked = Von Ihrer Organisation gesperrt, bleibt unverändert: { $key }
settings-backup-import = Importieren
settings-backup-done = Importiert. An diesem Computer hat sich noch nichts geändert: Prüfen Sie jede Seite und wenden Sie an, was Sie möchten.
settings-backup-invalid = Diese Datei kann nicht importiert werden: { $reason }
settings-backup-too-large = Diese Datei ist zu groß für eine IbexWall-Einstellungsdatei.
settings-snapshots-title = Systemschnappschüsse
settings-snapshots-body = Vor einer riskanten Änderung bittet IbexWall snapper um einen Systemschnappschuss und danach um einen zweiten. Schlägt der erste fehl, wird nichts geändert. Wiederhergestellt wird mit snapper.
settings-snapshots-unavailable = Auf diesem Computer nicht verfügbar: { $reason }
panel-system-snapshot = Zuerst wird ein Systemschnappschuss erstellt. Schlägt ein Schnappschuss fehl, hält IbexWall dort an.
change-snapshot-failed = Nichts wurde geändert: Der Systemschnappschuss ist fehlgeschlagen ({ $reason }). Um ohne ihn anzuwenden, schalten Sie Systemschnappschüsse in den Einstellungen aus.
change-snapshot-failed-partial = Der Systemschnappschuss ist fehlgeschlagen ({ $reason }), daher wurde diese Änderung nicht vorgenommen. Die vorherigen sind aktiv.
change-snapshot-after-failed = Die Änderung ist erfolgt, aber der Schnappschuss danach ist fehlgeschlagen: { $reason }
history-snapshot = Systemschnappschüsse { $pre } und { $post }
history-snapshot-open = Systemschnappschuss { $pre }, der danach ist fehlgeschlagen
dns-unsupported-title = Sicheres DNS kann auf diesem Computer noch nicht angewendet werden
dns-unsupported-body = Es arbeitet mit systemd-resolved oder damit, dass NetworkManager die Datei /etc/resolv.conf schreibt, und dieser Computer behandelt DNS anders. IbexWall stellt das nicht für Sie um. Die Anleitung erklärt, was unterstützt wird.
dns-unsupported-recheck = Erneut prüfen
dns-stale-title = Änderungen für sicheres DNS rückgängig machen
dns-stale-body = Die Änderungen sind noch aktiv, einschließlich der Sperre für unverschlüsseltes DNS, falls Sie sie gewählt haben. Machen Sie im Verlauf die Änderungen für sicheres DNS rückgängig, die neueste zuerst. Danach können Sie es neu einrichten.
dns-stale-history = Verlauf öffnen
