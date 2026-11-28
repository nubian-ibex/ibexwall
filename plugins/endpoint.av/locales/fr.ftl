av-infected-title = Un scanner a signalé un fichier
av-infected-summary = { $path } correspond à { $signature }. Ne l'ouvrez pas ; supprimez-le ou examinez-le dans un endroit sûr.
av-more-title = Et { $count } de plus
av-more-summary = { $count } autres fichiers ont été signalés. Lancez la vérification avec --json pour tous les voir.
av-nosignatures-title = ClamAV n'a pas de base de signatures
av-nosignatures-summary = ClamAV est installé mais n'a rien pour comparer les fichiers. Lancez d'abord freshclam (ou le minuteur de mise à jour de votre distribution).
av-noscanner-title = Aucun scanner antimalware n'est installé
av-noscanner-summary = Installez ClamAV (et YARA, pour des règles personnalisées) depuis votre distribution pour analyser des fichiers. IbexWall n'installe rien de lui-même.
av-may-affect-load = Une analyse lit de nombreux fichiers et ralentit l'ordinateur pendant son exécution.
av-selinux-title = SELinux empêche ClamAV de lire vos fichiers
av-selinux-summary = Une analyse s'exécuterait sans rien voir. Autorisez-la avec : sudo setsebool -P antivirus_can_scan_system on
detect-av-title = Analyse antimalveillance
detect-av-none = Aucun scanner de malveillance n'est installé. IbexWall n'installe rien ; pour en obtenir un, exécutez : { $install }
detect-av-ready = Une analyse vérifie : { $paths }. D'autres dossiers se choisissent avec : ibexctl plan endpoint.av --set action=scan --set paths=/dossier
detect-av-running = Une analyse est en cours sur { $paths }. Elle peut être longue ; revérifiez pour voir son résultat. L'annuler dans l'historique l'arrête.
detect-av-scanned = Une analyse a été exécutée ; ce qu'elle a signalé est listé ci-dessus. Une nouvelle vérifie : { $paths }
