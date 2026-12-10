app-name = IbexWall
app-tagline = Protección del sistema
nav-label = Navegación principal
nav-overview = Resumen
nav-plugins = Plugins
nav-posture = Postura del sistema
nav-history = Historial
nav-settings = Ajustes
sidebar-status-checking = Conectando con el servicio…
sidebar-status-active = Protección activa
sidebar-status-running = Servicio en ejecución
sidebar-version = Versión
sidebar-status-degraded = Servicio funcionando en parte
sidebar-status-offline = El servicio no responde
sidebar-status-no-access = Sin acceso al servicio
skip-to-content = Saltar al contenido

overview-title = Resumen
overview-last-check = Última comprobación completa { $when }
overview-never-checked = Aún no se ha hecho ninguna comprobación
overview-check-now = Comprobar ahora
overview-checking = Comprobando…
overview-status-protected = Tu equipo está protegido
overview-status-attention = Tu equipo puede estar mejor protegido
overview-status-unknown = Vamos a revisar tu equipo
overview-badge-protected = Protegido
overview-badge-attention = Atención
overview-badge-unknown = Sin comprobar
overview-summary =
    { $failed ->
        [0] Las { $assessed } comprobaciones que se pueden hacer aquí están en orden.
        [one] { $passed } de { $assessed } comprobaciones están en orden. Hay 1 recomendación que hace el sistema más seguro.
       *[other] { $passed } de { $assessed } comprobaciones están en orden. Hay { $failed } recomendaciones que hacen el sistema más seguro.
    }
overview-summary-unknown = Ejecuta una comprobación para ver lo bien protegido que está este equipo. No se cambia nada.
overview-view-recommendation = Ver recomendación
overview-view-all = Ver todas las protecciones
overview-run-first = Ejecutar la primera comprobación
overview-protections = Protecciones
overview-recommendation = Recomendación
overview-not-assessed =
    { $count ->
        [one] 1 comprobación aún no se puede evaluar.
       *[other] { $count } comprobaciones aún no se pueden evaluar.
    }

trust-no-change = Nada cambia en tu sistema sin tu aprobación
trust-undo = Todos los cambios se pueden deshacer
trust-open = Código abierto y auditable
trust-local = Tus datos se quedan en este equipo

score-label = Puntuación { $score } de 100
score-none = Aún no hay puntuación
score-of = de 100

card-boot = Arranque seguro
card-disk = Disco cifrado
card-firewall = Cortafuegos
card-confinement = Límites de programas
card-accounts = Acceso de administrador
card-ports = Exposición de red
card-updates = Actualizaciones y firmware
card-other = Otras comprobaciones
card-state-ok = En orden
card-state-attention = Atención
card-state-unknown = Sin evaluar
card-detail-checks = { $count } comprobaciones

outcome-pass = En orden
outcome-fail = Atención
outcome-not-applicable = No aplica aquí
outcome-not-assessed = Aún sin evaluar

severity-info = Info
severity-low = Baja
severity-medium = Media
severity-high = Alta
severity-critical = Crítica

state-loading = Cargando…
state-empty-title = Aún no hay nada que mostrar
state-empty-body = Ejecuta una comprobación y los resultados aparecerán aquí.
state-error-title = No se puede contactar con el servicio de IbexWall
state-error-body = El servicio de protección no respondió. Tus protecciones siguen funcionando; esta ventana simplemente no puede leer su estado.
state-denied-title = Se necesita permiso
state-denied-body = Tu cuenta no tiene permiso para leer esta información. Pide a un administrador que permita { $action }.
state-retry = Intentar de nuevo

theme-label = Tema
theme-system = Seguir el sistema
theme-light = Claro
theme-dark = Oscuro
language-label = Idioma

plugins-title = Plugins
plugins-subtitle = Cada protección es un plugin que puedes activar o desactivar
plugins-kind-check = Solo lectura
plugins-kind-control = Cambia el sistema
plugins-kind-monitor = Vigila
plugins-origin-official = Oficial
plugins-origin-community = Comunidad
plugins-origin-local = Local
plugins-enabled = Activado
plugins-disabled = Desactivado
plugins-detail = Detalle
plugins-close = Cerrar detalle
plugins-permissions = Qué puede hacer este plugin
plugins-permissions-write = Cambiar archivos en { $paths }
plugins-permissions-units = Controlar servicios: { $units }
plugins-permissions-sysctl = Establecer parámetros del kernel: { $keys }
plugins-permissions-exec = Ejecutar programas: { $commands }
plugins-permissions-nft = Añadir reglas de cortafuegos con su propio prefijo
plugins-permissions-none = Lee el sistema; no puede cambiar nada
plugins-findings = Hallazgos abiertos
plugins-no-findings = Sin hallazgos abiertos
plugins-locked = Establecido por tu organización
plugins-incompatible = No es compatible con este sistema

change-review = Revisar y aplicar
change-review-hint = Aún no cambia nada: primero revisas los cambios exactos.
change-done = Aplicado: este cambio está en vigor.
changebar-label = Cambios listos
changebar-title =
    { $count ->
        [one] 1 cambio listo
       *[other] { $count } cambios listos
    }
changebar-note = Nada cambia en tu sistema hasta que apliques.
changebar-discard = Descartar
changebar-review = Revisar y aplicar
panel-title-review = Revisar cambios
panel-title-applying = Aplicando
panel-title-keep = Mantener o deshacer
panel-title-done = Hecho
panel-step-review = Revisar
panel-step-apply = Aplicar
panel-step-keep = Mantener
panel-steps-label = Pasos
panel-close = Cerrar
panel-planning = Preparando la lista exacta de cambios…
panel-review-note = Esta es la lista exacta de lo que va a cambiar. Todavía no se ha cambiado nada.
panel-apply =
    { $count ->
        [one] Aplicar 1 cambio
       *[other] Aplicar { $count } cambios
    }
panel-applying-note = Aplicando los cambios. Si el sistema pide una contraseña, introdúcela en su ventana.
panel-keep-note = Los cambios están activos. Si todo sigue funcionando, mantenlos; si no, deshazlos.
panel-expired = Se acabó el tiempo, así que los cambios se deshicieron.
panel-stopped = No se mantuvo nada.
applying = Aplicando…
confirm-title = ¿Mantener los cambios?
plan-expires = Esta vista previa caduca { $when }

may-affect-label = Qué puede afectar esto
may-affect-title = Esto puede afectar
restore-point-note = Antes de cambiar nada se crea un punto de restauración ({ $point }).

keep-changes-title = Mantener los cambios
keep-changes-prompt = ¿Mantener los cambios? (quedan { $seconds } s; después se deshacen automáticamente)
keep-changes = Mantener cambios
undo-changes = Deshacer cambios

applied-committed = Cambios aplicados
applied-rolled-back = Cambios deshechos
simulate-empty = No hay nada que cambiar

posture-title = Postura del sistema
posture-subtitle = Cada comprobación, qué significa y cuánto vale
posture-how-title = Cómo lo calculamos
posture-how-intro = Cada comprobación tiene un peso según su gravedad. La puntuación es la suma de los pesos de las comprobaciones en orden, dividida entre los pesos de las comprobaciones que aplican a este equipo.
posture-how-weight = Peso
posture-how-outcome = Estado
posture-how-na = Las comprobaciones que no aplican aquí y las que aún no se pueden evaluar no cuentan ni a favor ni en contra de la puntuación.
posture-recommendation = Recomendación
posture-checks = Comprobaciones
posture-ok-summary = Ya protegido ({ $count })
posture-open-findings = Hallazgos abiertos ({ $count })
posture-filter-severity = Gravedad
posture-filter-plugin = Área
posture-filter-all = Todas
posture-filter-count = { $count ->
    [one] 1 mostrado
   *[other] { $count } mostrados
}
posture-check-no-detail = Aún no hay explicación registrada para esta comprobación.
finding-fix-none = Sin corrección de un clic para este: la explicación de arriba dice qué cambiar.

history-title = Historial
history-rp-title = Puntos de restauración
history-rp-body = Una marca a la que volver: todo lo que IbexWall cambió después se deshace, del más reciente al más antiguo.
history-rp-go = Volver
history-rp-after = deshace los cambios hechos después
history-rp-plan = A punto de deshacerse
history-rp-plan-count =
    { $count ->
        [one] Volver a "{ $name }" deshace 1 cambio:
       *[other] Volver a "{ $name }" deshace { $count } cambios, del más reciente al más antiguo:
    }
history-rp-name = Nombre
history-rp-name-hint = por ejemplo antes-del-experimento
history-rp-create = Crear
history-rp-empty = Todavía no hay puntos. Crea uno antes de probar algo grande.
history-subtitle = Cada cambio, quién lo aprobó y qué ocurrió
history-actor-user = { $actor }
history-actor-system = El propio IbexWall
history-result-committed = Aplicado y mantenido
history-result-rolled_back = Deshecho
history-result-pending_confirm = Esperando confirmación
history-result-failed = Falló (deshecho)
history-empty-title = Aún no ha cambiado nada
history-empty-body = Cuando apliques una protección, aparecerá aquí con una forma de deshacerla.
history-undo = Deshacer este cambio
history-view = Ver

settings-title = Ajustes
settings-subtitle = Apariencia, idioma y archivo de ajustes

nav-dns = DNS seguro
dns-title = DNS seguro
dns-subtitle = Cifra tus consultas DNS y bloquea rastreadores y dominios maliciosos
dns-tabs-label = Ajustes
dns-tab-provider = Proveedor
dns-tab-lists = Listas de bloqueo
dns-tab-protection = Protección
dns-tab-own = Servidores propios
dns-tab-changed = Cambiado, aún no aplicado
dns-unavailable-title = El DNS seguro no está disponible
dns-unavailable-body = El plugin de DNS seguro no está instalado en este equipo.
dns-status-off = El DNS seguro está desactivado
dns-status-off-body = Tu equipo envía las consultas DNS a través del servidor propio de la red.
dns-status-pass = Tus consultas DNS están cifradas
dns-status-pass-body = El resolvedor local está en marcha y responde por este equipo.
dns-status-fail = El DNS seguro está activado pero no funciona
dns-status-fail-body = El resolvedor local no responde. Revisa los ajustes de abajo o desactívalo.
dns-status-not_applicable = El DNS seguro no aplica aquí
dns-status-not_applicable-body = Este sistema no usa la configuración con la que funciona el DNS seguro.
dns-status-not_assessed = Este sistema aún no se puede comprobar
dns-status-not_assessed-body = El DNS seguro funciona con systemd-resolved o NetworkManager. Otras configuraciones aún no son compatibles.
dns-status-unknown = Comprobando
dns-status-unknown-body = El resultado aparecerá después de la siguiente comprobación.
dns-status-stale = Tus consultas DNS pueden estar bloqueadas
dns-status-stale-body = El DNS seguro se aplicó para una configuración de DNS que este equipo ya no usa.
dns-provider = Proveedor
dns-provider-quad9 = Quad9
dns-provider-quad9-logs = no registra las direcciones IP de los usuarios
dns-provider-cloudflare = Cloudflare
dns-provider-cloudflare-logs = trunca las direcciones IP y las elimina en 25 horas
dns-jurisdiction = Jurisdicción: { $code }
dns-transport = Cómo se cifran las consultas
dns-transport-tls = DNS sobre TLS (recomendado)
dns-transport-https = DNS sobre HTTPS
dns-transport-h3 = DNS sobre HTTPS (HTTP/3)
dns-transport-quic = DNS sobre QUIC
dns-list = Lista de bloqueo
dns-list-none = Ninguna
dns-list-hagezi-light = HaGeZi Light (menos bloqueos)
dns-list-hagezi-normal = HaGeZi Normal
dns-list-hagezi-pro = HaGeZi Pro (recomendada por sus autores)
dns-list-hagezi-pro-plus = HaGeZi Pro++ (más bloqueos)
dns-list-hagezi-ultimate = HaGeZi Ultimate (puede romper sitios)
dns-list-oisd-small = OISD small
dns-list-oisd-big = OISD big
dns-list-stevenblack = StevenBlack unified hosts
dns-enforcement = Rechazar DNS sin cifrar
dns-enforcement-body = Los programas no pueden enviar consultas DNS o DoT en claro esquivando el DNS seguro.
dns-block-doh = Impedir que los navegadores lo eludan
dns-block-doh-body = Pide a Firefox que mantenga desactivado su propio DNS. Los ajustes del navegador nunca se cambian sin tu aprobación.

change-failed-title = IbexWall no pudo continuar
change-failed-other = La solicitud falló. No se cambió nada.
change-waiting = Esperando autorización. Si el sistema pide tu contraseña, escríbela en la ventana.
notice-dismiss = Cerrar
checks-failed = No se pudo comprobar: { $names }. Los resultados mostrados de lo indicado pueden estar desactualizados.
auth-refused = El cambio no fue autorizado. Necesita un administrador de este equipo.
auth-required = Este cambio necesita la contraseña de un administrador.
auth-no-agent = Este cambio necesita una contraseña, pero no se pudo mostrar ninguna ventana de contraseña. Abre IbexWall desde tu sesión de escritorio o usa sudo ibexctl en una terminal.
change-locked = Este ajuste está bloqueado por tu organización.
change-unreachable = El servicio de IbexWall no responde. No se cambió nada.

dns-browser-policy = Desactivar el DNS cifrado propio de cada navegador
dns-browser-policy-body = Con tu aprobación, escribe la política de navegador que impide que Firefox, Chrome, Chromium, Brave y Edge usen sus propios servidores DoH. Solo se tocan los navegadores instalados en este equipo, y al deshacer el cambio se elimina la política.

dns-provider-adguard = AdGuard DNS
dns-provider-adguard-logs = no procesa datos personales; solo estadísticas generales de uso
dns-provider-dns4eu = DNS4EU (protector)
dns-provider-dns4eu-logs = consulta la documentación de privacidad del proveedor

dns-counters-title = Desde que se inició el resolvedor
dns-counter-blocked-list = Dominios bloqueados por la lista
dns-counter-blocked-doh = Intentos de llegar a otros servidores DoH
dns-counter-forwarded = Consultas reenviadas cifradas
dns-counter-errors = Fallos del servidor ascendente
dns-counters-updated = Actualizado { $when }.
dns-counters-not-running = El resolvedor no está informando ahora mismo.
dns-counters-privacy = Solo recuentos. IbexWall no registra qué dominios consultas.

nav-apps = Aplicaciones y red
apps-title = Aplicaciones y red
apps-subtitle = Mira qué programas usan internet y a dónde se conectan.
apps-mode-allow = Permitir
apps-mode-allow-body = Acceso libre a internet.
apps-mode-monitor = Supervisar
apps-mode-monitor-body = Acceso libre, pero todo queda registrado.
apps-mode-ask = Preguntar
apps-mode-ask-body = Tú decides en cada destino nuevo.
apps-mode-block = Bloquear
apps-mode-block-body = Sin acceso a internet.
apps-mode-unavailable = No disponible mientras el monitor de conexiones está apagado o el kernel no permite el rastreo de programas.
apps-mode-unavailable-container = Preguntar no puede retener las conexiones de un contenedor. Permítelo o bloquéalo en su lugar.
apps-mode-failed = No se pudo cambiar el modo. Inténtalo de nuevo.
apps-mode-group = Modo de red para { $app }
apps-monitor-running = El monitor de conexiones está en marcha.
apps-monitor-limited = El monitor de conexiones está en marcha con una limitación: { $reason }
apps-monitor-limited-body = Con este límite, las reglas por programa (Preguntar, Bloquear) no pueden actuar sobre sus conexiones: quedan en Monitorar. Siguen funcionando: la lista, los totales y las reglas por cgroup, como las de Flatpak. El límite viene de una configuración del propio sistema; vea la guía de problemas.
apps-monitor-off = El monitor de conexiones está apagado: { $reason }
apps-monitor-off-body = Las aplicaciones y los destinos aparecen aquí cuando está en marcha. No se bloquea nada mientras está apagado.
apps-monitor-turn-on = Activar el monitor de conexiones
apps-search = Buscar aplicaciones
apps-filters = Filtrar aplicaciones
apps-filter-all = Todas · { $count }
apps-filter-active = Conectadas ahora · { $count }
apps-filter-new = Nuevas · { $count }
apps-list-label = Aplicaciones
apps-empty-title = Aún no se ha visto ninguna aplicación
apps-empty-body = Los programas aparecen aquí después de su primera conexión.
apps-none-match = Ninguna aplicación coincide con tu búsqueda.
apps-kind-flatpak = Flatpak
apps-kind-snap = Snap
apps-kind-desktop_app = Aplicación
apps-kind-system_service = Servicio del sistema
apps-kind-container = Contenedor
apps-kind-cli = Programa
apps-kind-unknown = Desconocido
apps-new-badge = Nueva
apps-summary =
    { $destinations ->
        [one] 1 destino
       *[other] { $destinations } destinos
    } · { $connections ->
        [one] 1 conexión
       *[other] { $connections } conexiones
    }
apps-last-activity = Última actividad { $when }
apps-select = Mostrar detalles de { $app }
apps-details-title = Detalles
apps-details-hint = Elige una aplicación para ver a dónde se conecta.
apps-package = Paquete: { $name }
apps-exe = Archivo del programa: { $path }
apps-first-seen = Vista por primera vez { $when }
apps-where = A dónde se conecta
apps-no-destinations = Aún no se ha registrado ningún destino.
apps-no-domain = sin dominio conocido
apps-port = puerto { $port }
apps-times =
    { $count ->
        [one] 1 vez
       *[other] { $count } veces
    }
apps-block-title = Cortar el acceso a la red de esta aplicación
apps-block-body = Flatpak iniciará esta aplicación sin acceso a la red. Puedes deshacerlo desde el Historial.
apps-block-scope = Funciona con las aplicaciones Flatpak instaladas para todo el sistema. Las instaladas para un solo usuario no se pueden cambiar desde aquí.
apps-block-start = Bloquear el acceso a la red
apps-block-enable-failed = No se pudo activar el plugin de red de Flatpak.
apps-block-unavailable = El bloqueo no está disponible en este sistema.
apps-block-other = El bloqueo de una sola aplicación llegará con el cortafuegos, en una versión posterior.
apps-volume = { $size } en 24 h
apps-traffic-title = Uso en las últimas 24 horas
apps-traffic-label = Datos recibidos y enviados por esta app en las últimas 24 horas, cada 15 minutos
apps-traffic-received = Recibido { $size }
apps-traffic-sent = Enviado { $size }
apps-traffic-none = No se contó nada en las últimas 24 horas.
apps-traffic-from = Hace 24 horas
apps-traffic-now = Ahora
apps-traffic-note = Cuenta lo que cruza la red, cabeceras incluidas, como un contador de red. Las conexiones que una app acepta y el tráfico dentro de este equipo no se cuentan.
apps-privacy = Todo lo que se muestra se queda en este equipo. Solo se guardan recuentos, horas y totales de bytes, nunca lo que se envió.

nav-firewall = Cortafuegos
firewall-title = Cortafuegos
firewall-subtitle = Elige quién puede llegar a este equipo, a través del cortafuegos que tu sistema ya usa.
firewall-manager = Gestionado por { $manager }
firewall-manager-firewalld = firewalld
firewall-manager-ufw = ufw
firewall-manager-nftables = La protección propia de IbexWall
firewall-status-active = El cortafuegos está activado
firewall-status-inactive = El cortafuegos está desactivado
firewall-status-unknown = Se desconoce el estado del cortafuegos
firewall-switch-on = El cortafuegos está activado: desactivarlo
firewall-switch-off = El cortafuegos está desactivado: activarlo
firewall-own-off-hint = Esta es la protección propia de IbexWall. Para desactivarla, deshaz en el Historial el cambio que la activó.
firewall-zone = Zona: { $zone }
firewall-inactive-body = Nada filtra las conexiones que llegan desde otros equipos.
firewall-enable-body = Se rechazan las conexiones de otros equipos, excepto las que tú iniciaste, el tráfico local, la configuración de red y los servicios que están escuchando ahora, para que tu sesión actual siga funcionando. Las interfaces de contenedores y VPN no se tocan.
firewall-enable-keep = Mantener accesible lo que está escuchando
firewall-turn-on-body = { $manager } está instalado pero desactivado, así que nada filtra lo que entra. IbexWall puede activarlo a través del propio { $manager }; los servicios que escuchan ahora siguen accesibles, para que tu sesión actual siga funcionando, y tienes un momento para mantener o deshacer el cambio.
firewall-allowed-ports = Puertos permitidos
firewall-allowed-services = Servicios permitidos
firewall-none = Ninguno
firewall-allowed-summary = Ya permitido ({ $count })
firewall-remove = Quitar { $what }
firewall-add-title = Permitir un puerto
firewall-port = Puerto
firewall-protocol = Protocolo
firewall-allow = Permitir este puerto
firewall-port-invalid = Introduce un puerto entre 1 y 65535.
firewall-forms-off = Activa primero el cortafuegos (la tarjeta de arriba): hasta entonces no hay dónde añadir un puerto.
firewall-port-covered = { $port } ya está permitido por esta regla: { $rule }. No necesita una regla propia.
firewall-service-title = Permitir un servicio
firewall-service-name = Nombre del servicio
firewall-service-allow = Permitir este servicio
firewall-service-invalid = Usa letras, dígitos, guiones y guiones bajos.
firewall-listening-title = Escuchando en todas las direcciones
firewall-listening-body = Estos programas aceptan conexiones en todas las interfaces de red. Los puertos sin una regla propia aún pueden ser accesibles a través de un servicio o de un valor predeterminado.
firewall-other-title = Reglas leídas pero no editadas
firewall-profiles-title = Perfil de red
firewall-profiles-body = Un perfil decide cuánto de este equipo puede ver una red.
firewall-profile-home = Casa
firewall-profile-home-body = Otros dispositivos de casa pueden acceder a los servicios compartidos.
firewall-profile-work = Trabajo
firewall-profile-work-body = Las reglas de una red de trabajo.
firewall-profile-public = Pública
firewall-profile-public-body = Una red que no controlas: solo está abierto lo que tú elegiste.
firewall-profile-travel = Viaje
firewall-profile-travel-body = Nada entra sin ser pedido. SSH también está cerrado.
firewall-profile-unavailable = Los perfiles necesitan firewalld.
firewall-profile-apply = Cambiar a { $profile }
firewall-networks-title = Redes
firewall-network-suggestion = Perfil sugerido: { $profile }
firewall-kind-wired = Cableada
firewall-kind-wifi_secured = Wi-Fi con contraseña
firewall-kind-wifi_open = Wi-Fi abierta
firewall-kind-other = Otra
firewall-warning-open-network = Esta red es abierta: cualquiera cercano puede unirse. Viaje mantiene todo cerrado.
firewall-warning-unknown-network = IbexWall no conoce este tipo de red. Viaje mantiene todo cerrado.

prompt-title = { $app } quiere acceder a internet
prompt-destination = Destino
prompt-program = Programa
prompt-address = Dirección
prompt-allow = Permitir
prompt-block = Bloquear
prompt-scope-label = Recordar esta decisión
prompt-scope-always = Siempre, para esta aplicación
prompt-scope-destination = Solo para este destino
prompt-scope-once = Solo esta vez
prompt-countdown = Sin respuesta en { $seconds } s, la conexión se permite.
prompt-more = { $count } más en espera
prompt-failed = No se pudo enviar la respuesta. Puede que haya caducado.
risk-reboot-to-revert = Esto no se puede deshacer hasta que se reinicie el equipo. Deshacer el cambio en el Historial no lo revertirá.

nav-assistant = Asistente
assistant-title = Asistente de IA
assistant-subtitle = Cambios que sugirió un asistente de IA, a la espera de tu decisión
assistant-promise-title = Qué puede y qué no puede hacer un asistente
assistant-promise-propose = Puede leer tu estado de seguridad y sugerir cambios. No puede aplicar, aprobar ni deshacer nada.
assistant-promise-log = Todo lo que hace se escribe en un registro que muestra si se eliminó alguna línea.
assistant-promise-undo = Todo cambio que apruebes se puede deshacer desde el Historial. Nunca se aceptan cambios que no se puedan deshacer.
assistant-pending-title = Esperando por ti ({ $count })
assistant-decided-title = Decididas
assistant-empty-title = Aún no hay sugerencias
assistant-empty-body = Cuando un asistente que conectaste sugiera un cambio, aparecerá aquí. No se aplica nada hasta que lo apruebes.
assistant-from = Sugerido por { $client } (una IA)
assistant-would-do = Qué cambiaría
assistant-says = Escrito por la IA, no comprobado por IbexWall
assistant-reversible-immediate = Se puede deshacer de inmediato
assistant-reversible-reboot = Se puede deshacer después de reiniciar
assistant-confirm-needed = Tendrás unos segundos para confirmar después de aplicarlo.
assistant-approve = Aprobar y aplicar
assistant-reject = Rechazar
assistant-status-pending = En espera
assistant-status-approved = Aprobada
assistant-status-rejected = Rechazada
assistant-status-expired = Caducada
assistant-stale = El plan cambió desde que se sugirió, así que no se aplicó nada. Pide al asistente que lo sugiera de nuevo.
assistant-failed = No se pudo enviar la decisión. Puede que la sugerencia haya caducado.

dns-own-title = Tus propios servidores DNS
dns-own-body = Usa un resolvedor en el que confíes o que debas usar: tu router, el servidor de tu empresa o el de tu VPN. Las consultas de todo lo demás siguen cifradas.
dns-network-title = Tu red ofrece servidores DNS
dns-network-body = El DNS seguro no los usa por sí solo, así que no ocurre nada con tus consultas hasta que elijas.
dns-network-use = Usar { $address }
dns-plain-warning = Las consultas dirigidas a { $servers } van sin cifrar a ese servidor local; cualquiera en esa red puede leerlas.
dns-own-enable = Usar mis propios servidores en lugar de un proveedor
dns-own-primary = Primer servidor (dirección IP)
dns-own-secondary = Segundo servidor, que se usa si el primero no responde (opcional)
dns-own-transport = Cómo se accede a él
dns-own-plain = Sin cifrado (solo red local)
dns-own-tls = Cifrado (DNS sobre TLS)
dns-own-name = Nombre en el certificado del servidor
dns-own-order = Responde el primer servidor; el segundo toma el relevo cuando este no puede.
dns-own-split-title = Dominios internos
dns-own-split-body = Los nombres de estos dominios (por ejemplo, los de tu empresa) van a otro servidor local; todo lo demás usa los servidores de arriba.
dns-own-domains = Dominios, separados por comas
dns-own-route = Servidor para esos dominios (dirección IP)
dns-own-problem-primary = Introduce el primer servidor.
dns-own-problem-address = Una de las direcciones no es una dirección IP válida.
dns-own-problem-public-plain = El DNS sin cifrar solo se permite para direcciones de tu propia red. Usa la opción cifrada para servidores públicos.
dns-own-problem-name = Un servidor cifrado necesita el nombre de su certificado.
dns-own-problem-domain = Uno de los dominios no es válido.
dns-own-problem-route = Introduce el servidor para los dominios internos.
dns-own-problem-route-server = El servidor para los dominios internos debe ser una dirección de tu propia red.

connect-title = Conectar una IA
connect-body = Elige el programa que usas, pega el texto de abajo en sus ajustes y luego elige qué puede hacer. La IA lee tu estado de seguridad; nunca puede aplicar un cambio por sí sola.
connect-client = Programa
connect-client-claude-code = Claude Code
connect-client-opencode = OpenCode
connect-client-vscode = VS Code
connect-client-cursor = Cursor
connect-client-gemini-cli = Gemini CLI
connect-card-remote = En este equipo o por la red
connect-card-local = Solo en este equipo
connect-paste = Pon esto en { $where }:
connect-copy = Copiar
connect-copied = Copiado
connect-allow-title = Qué puede hacer
connect-allow-body = Sin una elección aquí, una IA solo puede leer tu puntuación y tus hallazgos.
connect-preset = Permitido
connect-preset-read = Solo lectura
connect-preset-plan = Leer y planificar
connect-preset-propose = Leer, planificar y sugerir cambios
connect-preset-read-body = Ve tu puntuación, tus hallazgos y los eventos recientes, y nada más.
connect-preset-plan-body = También puede mostrarte lo que haría un cambio, sin realizarlo.
connect-preset-propose-body = También puede dejar aquí una sugerencia para que la apruebes o la rechaces. Tú decides; nunca aplica nada.
remote-title = Acceder a IbexWall desde otro equipo
remote-body = Desactivado por defecto. Cuando se activa, una IA en otra máquina puede conectarse mediante una conexión cifrada, pero solo con una clave que crees aquí.
remote-on = Activado, escuchando en { $listen }
remote-off = Desactivado
remote-tokens-title = Claves
remote-tokens-none = Aún no hay claves.
remote-expires = caduca { $day }
remote-no-expiry = no caduca
remote-revoke = Quitar
remote-revoke-body = Al quitar una clave, deja de funcionar al instante. Revisa el cambio de abajo.
remote-new-title = Crear una clave
remote-new-name = Para qué sirve
remote-new-expires = Deja de funcionar el
remote-new-secret = Tu propio secreto (opcional)
remote-new-secret-help = Déjalo vacío para que se genere uno seguro por ti. Si eliges uno, usa al menos 24 letras, dígitos, - o _, con mucha variedad.
remote-new-make = Crear la clave
remote-new-failed = No se pudo crear la clave. Revisa el nombre y el secreto.
remote-token-once = Copia esta clave ahora. No se vuelve a mostrar e IbexWall solo guarda una huella de ella.
remote-token-env = En el otro equipo, guárdala en la variable de entorno IBEXWALL_MCP_TOKEN, nunca en un archivo que compartas.
remote-token-review = Revisa el cambio de abajo para dejar entrar esta clave.
remote-switch-title = Activarlo o desactivarlo
remote-tls = Solo habla cifrado (TLS). Crea antes el certificado de arriba.
remote-listen = Escuchar en
remote-listen-help = 127.0.0.1 lo mantiene en este equipo. Usa 0.0.0.0 con un puerto para dejar entrar a otros equipos.
remote-turn-on = Activar
remote-turn-off = Desactivar
remote-url = Dirección para el otro equipo: { $url }
remote-cert-title = Certificado
remote-cert-body = El otro equipo comprueba que habla con este mediante este certificado. IbexWall lo crea aquí, válido durante un año.
remote-cert-fingerprint = Huella. Compruébala en el otro equipo antes de confiar en el certificado:
remote-cert-hosts = La dirección de ESTE equipo, tal como la escribirá el otro
remote-cert-hosts-help = El otro equipo se conecta a esta dirección y la comprueba con el certificado; usa la IP o el nombre de este equipo, no el del otro. Por ejemplo: 192.168.1.20, mcp.casa.example. Separa con comas.
remote-cert-make = Crear el certificado
remote-cert-replace = Reemplazar el certificado
remote-cert-never-shown = La clave privada se crea cuando aplicas el cambio. Nunca se muestra y solo puede leerla el servidor MCP.
detected-use = Usar esta sugerencia
detected-review = Revisar el cambio sugerido
scan-now = Analizar ahora
scan-every = Repetir
scan-hourly = Cada hora
scan-daily = Cada día
scan-weekly = Cada semana
scan-schedule = Programar
scan-check-again = Volver a comprobar

nav-hardening = Refuerzo
hardening-title = Refuerzo
hardening-subtitle = Ajustes recomendados de guías de seguridad publicadas. Mira de dónde viene cada uno y qué puede romper, elige, revisa y aplica; todos los cambios se pueden deshacer.
hardening-count = { $applied } de { $total } ajustes recomendados ya están aplicados.
hardening-area-kernel = Kernel
hardening-area-memory = Memoria
hardening-area-filesystem = Archivos y montajes
hardening-area-network = Red
hardening-status-applied = Aplicado
hardening-applied-summary = { $count } ya en vigor
hardening-status-open = Sin aplicar
hardening-status-unknown = No se aplica aquí
hardening-risk-low = Riesgo bajo
hardening-risk-medium = Puede afectar a algunos programas
hardening-risk-high = Puede romper cosas
hardening-breaks = Puede romper:
hardening-sources = Fuente:
hardening-more = Más sobre este ajuste
hardening-applied = Aplicado. { $count } cambios están en vigor.
hardening-undo = Deshacer todo
hardening-undone = Se deshicieron todos los cambios.
hardening-stopped = El cambio de { $plugin } no se mantuvo, así que no se aplicó el resto.
language-system = Idioma del sistema ({ $language })
nav-compliance = Conformidad
compliance-title = Conformidad
compliance-subtitle = Los controles de cada marco, verificados contra lo que esta máquina mide hoy.
compliance-profiles = Marcos
compliance-empty = No hay perfiles de conformidad instalados.
compliance-controls = { $count } controles
compliance-evaluated = Evaluado { $when }
compliance-doc = Dónde se explica
compliance-reevaluate = Reevaluar
compliance-apply-missing = Aplicar lo que falta ({ $count })
compliance-apply-note = Abre una revisión con todas las correcciones que ofrecen estos controles. Nada cambia hasta que la apliques; los controles sin corrección de un clic siguen en la lista para hacerlos a mano.
compliance-attest = Confirmo que esto se cumple
compliance-except = Registrar una excepción
compliance-attest-help = Indica quién responde de este control y qué se cumple. Se guarda con el informe y aparece en él.
compliance-except-help = Indica quién acepta el riesgo y por qué. Termina en la fecha elegida y el control cuenta como excepción, nunca como conforme.
compliance-owner = Quién responde
compliance-attest-text = Qué se cumple
compliance-except-text = Por qué se acepta
compliance-expiry-required = Termina el (obligatorio)
compliance-expiry-optional = Termina el (opcional)
compliance-save = Guardar
compliance-answer-invalid = Rellena quién, el texto y una fecha que no haya pasado.
compliance-answer-expiry = Una excepción necesita fecha de fin.
compliance-needs-answer = Una persona debe responder este: ninguna comprobación lo mide.
compliance-complete = { $percent }% de los controles están en orden
compliance-status-compliant = Conforme
compliance-status-non-compliant = No conforme
compliance-status-not-assessed = No evaluado
compliance-status-needs-attestation = Requiere atestación
compliance-status-not-applicable = No aplicable
compliance-status-excepted = Con excepción
compliance-not-certified = Conformidad significa que los controles técnicos mapeados se cumplen, no una certificación: la certificación viene de una auditoría independiente.

## Organisation (managed mode)
nav-organisation = Organización
org-title = Organización
org-subtitle = Lo que la organización que gestiona este equipo ha definido y lo que recibe.
org-empty = No hay ninguna política de organización aplicada en este equipo.
org-managed = Gestionado por tu organización
org-synced = Los ajustes de abajo vienen de una política firmada por tu organización. Se aplican localmente; no se descarga nada de internet.
org-notice = Sigues viendo todos los cambios en el Historial, y los ajustes bloqueados siguen vigentes sin conexión.
org-rules = Ajustes bloqueados
org-locked = Bloqueado
org-whats-sent = Lo que recibe la organización
org-sent = Se envía en los informes
org-sent-posture = Puntuación de seguridad y protecciones
org-sent-findings = Hallazgos abiertos por gravedad
org-sent-versions = Versiones de los paquetes instalados
org-sent-audit = Cambios realizados y quién los hizo
org-never = Nunca se envía
org-never-browsing = Sitios visitados o historial de DNS
org-never-files = Tus archivos o sus nombres
org-never-screen = Tu pantalla
org-never-keystrokes = Lo que escribes
settings-managed-title = Organización
settings-managed-yes = Una organización gestiona este equipo con una política firmada. Algunos ajustes están bloqueados.
settings-managed-no = Este equipo no está gestionado por una organización. Si tu empresa usa IbexWall, su administrador aplica una política firmada, y entonces esta sección y la pantalla Organización muestran lo que define.
settings-managed-open = Abrir la pantalla Organización

## What is missing
missing-title = Lo que necesitan algunas protecciones
missing-body = Estas protecciones están activadas y necesitan un programa que no está instalado. IbexWall no instala nada: copia el comando y ejecútalo en una terminal. La tarjeta sigue cuando la base de datos de paquetes cambia.
missing-copy = Copiar el comando
missing-copied = Copiado

## First run
welcome-step = Paso { $step } de { $total }
welcome-intro-title = Te damos la bienvenida a IbexWall
welcome-intro-body = IbexWall comprueba cómo está protegido este equipo y te ayuda a cambiarlo: el cortafuegos, el DNS seguro, las actualizaciones, las cuentas y más. Cada cambio se muestra antes de aplicarse y se puede deshacer desde el Historial.
welcome-intro-password = Los cambios en el sistema necesitan un administrador: tu escritorio pide tu contraseña y la recuerda unos minutos.
welcome-intro-admins = Un administrador puede dejar que cuentas elegidas cambien IbexWall sin contraseña, añadiéndolas al grupo ibexwall-admins. Nadie está en él hasta que alguien lo añade.
welcome-intro-local = Todo se queda en este equipo. IbexWall no envía nada a ninguna parte.
welcome-check-title = Una primera comprobación
welcome-check-body = IbexWall revisa las protecciones activadas y da una puntuación. Solo lee; no se cambia nada.
welcome-check-run = Comprobar ahora
welcome-check-again = Comprobar de nuevo
welcome-check-score = Tu puntuación es { $score } de 100. El Resumen muestra qué la subiría.
welcome-protect-title = Activar protecciones
welcome-protect-body = Estas protecciones leen y avisan; no cambian nada hasta que lo pidas. Elige las que quieres activar; tu contraseña se pide una vez.
welcome-protect-none = Las protecciones recomendadas ya están activadas.
welcome-protect-turn-on = Activar las seleccionadas
welcome-protect-done = { $count ->
    [one] Se activó una protección.
   *[other] Se activaron { $count } protecciones.
}
welcome-missing-title = Lo que falta
welcome-missing-body = Algunas protecciones necesitan un programa que no está instalado. IbexWall no instala nada por sí mismo; aquí tienes los comandos, si los quieres. Puedes hacerlo más tarde desde el Resumen.
welcome-organisation-title = Si una organización gestiona este equipo
welcome-organisation-body = En el trabajo, un administrador puede gestionar IbexWall con una política firmada. Entonces algunos ajustes quedan bloqueados, y Ajustes y la pantalla Organización muestran lo que la organización definió y lo que recibe. En casa, nada cambia.
welcome-nav = Pasos de bienvenida
welcome-back = Atrás
welcome-skip = Omitir
welcome-next = Siguiente
welcome-finish = Listo
settings-welcome-title = Bienvenida
settings-welcome-body = Vuelve a ver los primeros pasos: la comprobación, las protecciones para activar y lo que falta.
settings-welcome-open = Mostrar la bienvenida
settings-backup-title = Archivo de ajustes
settings-backup-body = Guarde los ajustes de IbexWall en un archivo o léalos desde uno. Importar nunca cambia este equipo: tú revisas y aplicas en cada pantalla.
settings-backup-export = Guardar en un archivo
settings-backup-saved = Guardado en { $path }
settings-backup-choose = Elegir un archivo para importar
settings-backup-preview = Lo que cambiaría este archivo
settings-backup-same = El archivo coincide con este equipo. No hay nada que importar.
settings-backup-setting = { $plugin }: { $key }
settings-backup-plugin-on = { $plugin }: activar
settings-backup-plugin-off = { $plugin }: desactivar
settings-backup-locked = Bloqueado por su organización, se mantiene como está: { $key }
settings-backup-import = Importar
settings-backup-done = Importado. Todavía no cambió nada en este equipo: revise cada pantalla y aplique lo que quiera.
settings-backup-invalid = Este archivo no se puede importar: { $reason }
settings-backup-too-large = Este archivo es demasiado grande para ser un archivo de ajustes de IbexWall.
settings-snapshots-title = Instantáneas del sistema
settings-snapshots-body = Antes de un cambio con riesgo, IbexWall pide a snapper una instantánea del sistema, y otra después. Si la primera falla, no se cambia nada. La restauración se hace con snapper.
settings-snapshots-unavailable = No disponible en este equipo: { $reason }
panel-system-snapshot = Primero se crea una instantánea del sistema. Si una instantánea falla, IbexWall se detiene ahí.
change-snapshot-failed = No se cambió nada: la instantánea del sistema falló ({ $reason }). Para aplicar sin ella, desactive las instantáneas del sistema en Ajustes.
change-snapshot-failed-partial = La instantánea del sistema falló ({ $reason }), así que este cambio no se hizo. Los anteriores están aplicados.
change-snapshot-after-failed = El cambio está hecho, pero la instantánea posterior falló: { $reason }
history-snapshot = Instantáneas del sistema { $pre } y { $post }
history-snapshot-open = Instantánea del sistema { $pre }; la posterior falló
dns-unsupported-title = El DNS seguro todavía no se puede aplicar en este equipo
dns-unsupported-body = Funciona con systemd-resolved, o con NetworkManager escribiendo /etc/resolv.conf, y este equipo gestiona el DNS de otra forma. IbexWall no hace ese cambio por ti. La guía explica qué es compatible.
dns-unsupported-recheck = Comprobar de nuevo
dns-stale-title = Deshaz los cambios del DNS seguro
dns-stale-body = Los cambios siguen aplicados, incluido el bloqueo del DNS sin cifrar si lo elegiste. En el Historial, deshaz los cambios del DNS seguro, del más reciente al más antiguo. Después puedes configurarlo de nuevo.
dns-stale-history = Abrir el Historial
