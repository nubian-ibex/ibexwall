app-name = IbexWall
app-tagline = Proteção do sistema
nav-label = Navegação principal
nav-overview = Visão geral
nav-plugins = Plugins
nav-posture = Segurança do sistema
nav-history = Histórico
nav-settings = Configurações
sidebar-status-checking = Conectando ao serviço…
sidebar-status-active = Proteção ativa
sidebar-status-running = Serviço em execução
sidebar-version = Versão
sidebar-status-degraded = Serviço funcionando em parte
sidebar-status-offline = O serviço não responde
sidebar-status-no-access = Sem acesso ao serviço
skip-to-content = Pular para o conteúdo

overview-title = Visão geral
overview-last-check = Última verificação completa { $when }
overview-never-checked = Nenhuma verificação foi feita ainda
overview-check-now = Verificar agora
overview-checking = Verificando…
overview-status-protected = Seu computador está protegido
overview-status-attention = Seu computador pode estar mais protegido
overview-status-unknown = Vamos verificar seu computador
overview-badge-protected = Protegido
overview-badge-attention = Atenção
overview-badge-unknown = Não verificado
overview-summary =
    { $failed ->
        [0] Todas as { $assessed } verificações possíveis aqui estão em dia.
        [one] { $passed } de { $assessed } verificações estão em dia. Há 1 recomendação que deixa o sistema mais seguro.
       *[other] { $passed } de { $assessed } verificações estão em dia. Há { $failed } recomendações que deixam o sistema mais seguro.
    }
overview-summary-unknown = Faça uma verificação para ver o quanto este computador está protegido. Nada é alterado.
overview-view-recommendation = Ver recomendação
overview-view-all = Ver todas as proteções
overview-run-first = Fazer a primeira verificação
overview-protections = Proteções
overview-recommendation = Recomendação
overview-not-assessed =
    { $count ->
        [one] 1 verificação ainda não pode ser avaliada.
       *[other] { $count } verificações ainda não podem ser avaliadas.
    }

trust-no-change = Nada muda no sistema sem a sua aprovação
trust-undo = Toda alteração pode ser desfeita
trust-open = Código aberto e auditável
trust-local = Seus dados ficam neste computador

score-label = Pontuação { $score } de 100
score-none = Sem pontuação ainda
score-of = de 100

card-boot = Inicialização segura
card-disk = Disco criptografado
card-firewall = Firewall
card-confinement = Limites dos programas
card-accounts = Acesso de administrador
card-ports = Exposição na rede
card-updates = Atualizações e firmware
card-other = Outras verificações
card-state-ok = Em dia
card-state-attention = Atenção
card-state-unknown = Não avaliado
card-detail-checks = { $count } verificações

outcome-pass = Em dia
outcome-fail = Atenção
outcome-not-applicable = Não se aplica aqui
outcome-not-assessed = Ainda não avaliado

severity-info = Informação
severity-low = Baixa
severity-medium = Média
severity-high = Alta
severity-critical = Crítica

state-loading = Carregando…
state-empty-title = Nada para mostrar ainda
state-empty-body = Faça uma verificação e os resultados aparecerão aqui.
state-error-title = Não foi possível falar com o serviço do IbexWall
state-error-body = O serviço de proteção não respondeu. Suas proteções continuam funcionando; esta janela só não consegue ler o estado delas.
state-denied-title = Permissão necessária
state-denied-body = Sua conta não tem permissão para ler esta informação. Peça a um administrador para liberar { $action }.
state-retry = Tentar de novo

theme-label = Tema
theme-system = Seguir o sistema
theme-light = Claro
theme-dark = Escuro
language-label = Idioma

plugins-title = Plugins
plugins-subtitle = Cada proteção é um plugin que você pode ligar ou desligar
plugins-kind-check = Somente leitura
plugins-kind-control = Altera o sistema
plugins-kind-monitor = Monitora
plugins-origin-official = Oficial
plugins-origin-community = Comunidade
plugins-origin-local = Local
plugins-enabled = Ligado
plugins-disabled = Desligado
plugins-detail = Detalhes
plugins-close = Fechar detalhes
plugins-permissions = O que este plugin pode fazer
plugins-permissions-write = Alterar arquivos em { $paths }
plugins-permissions-units = Controlar serviços: { $units }
plugins-permissions-sysctl = Definir parâmetros do kernel: { $keys }
plugins-permissions-exec = Executar programas: { $commands }
plugins-permissions-nft = Adicionar regras de firewall com prefixo próprio
plugins-permissions-none = Ler o sistema; ele não pode alterar nada
plugins-findings = Achados abertos
plugins-no-findings = Nenhum achado aberto
plugins-locked = Definido pela sua organização
plugins-incompatible = Incompatível com este sistema

change-review = Revisar e aplicar
change-review-hint = Ainda nada muda: você revisa antes as mudanças exatas.
change-done = Aplicado: esta mudança está em vigor.
changebar-label = Mudanças prontas
changebar-title =
    { $count ->
        [one] 1 mudança pronta
       *[other] { $count } mudanças prontas
    }
changebar-note = Nada muda no seu sistema até você aplicar.
changebar-discard = Descartar
changebar-review = Revisar e aplicar
panel-title-review = Revisar mudanças
panel-title-applying = Aplicando
panel-title-keep = Manter ou desfazer
panel-title-done = Concluído
panel-step-review = Revisar
panel-step-apply = Aplicar
panel-step-keep = Manter
panel-steps-label = Etapas
panel-close = Fechar
panel-planning = Preparando a lista exata de mudanças…
panel-review-note = Esta é a lista exata do que vai mudar. Nada foi alterado ainda.
panel-apply =
    { $count ->
        [one] Aplicar 1 mudança
       *[other] Aplicar { $count } mudanças
    }
panel-applying-note = Aplicando as mudanças. Se o sistema pedir uma senha, digite-a na janela dele.
panel-keep-note = As mudanças estão ativas. Se tudo continua funcionando, mantenha; senão, desfaça.
panel-expired = O tempo acabou, então as mudanças foram desfeitas.
panel-stopped = Nada foi mantido.
applying = Aplicando…
confirm-title = Manter as alterações?
plan-expires = Esta prévia expira { $when }

may-affect-label = O que isto pode afetar
may-affect-title = Isto pode afetar
restore-point-note = Um ponto de restauração ({ $point }) é criado antes de qualquer alteração.

keep-changes-title = Manter as alterações
keep-changes-prompt = Manter as alterações? ({ $seconds } s restantes, depois disso elas são desfeitas automaticamente)
keep-changes = Manter alterações
undo-changes = Desfazer alterações

applied-committed = Alterações aplicadas
applied-rolled-back = Alterações desfeitas
simulate-empty = Nada a alterar

posture-title = Segurança do sistema
posture-subtitle = Cada verificação, o que significa e quanto vale
posture-how-title = Como calculamos
posture-how-intro = Cada verificação tem um peso por severidade. A pontuação é a soma dos pesos das verificações em dia, dividida pelos pesos das verificações que se aplicam a este computador.
posture-how-weight = Peso
posture-how-outcome = Situação
posture-how-na = Verificações que não se aplicam aqui e as que ainda não podem ser avaliadas não contam a favor nem contra.
posture-recommendation = Recomendação
posture-checks = Verificações
posture-ok-summary = Já protegido ({ $count })
posture-open-findings = Achados abertos ({ $count })
posture-filter-severity = Gravidade
posture-filter-plugin = Área
posture-filter-all = Todas
posture-filter-count = { $count ->
    [one] 1 exibido
   *[other] { $count } exibidos
}
posture-check-no-detail = Ainda não há explicação registrada para esta verificação.
finding-fix-none = Sem correção de um clique para este: a explicação acima diz o que mudar.

history-title = Histórico
history-rp-title = Pontos de restauração
history-rp-body = Uma marca para voltar: tudo o que o IbexWall mudou depois dela é desfeito, do mais recente para o mais antigo.
history-rp-go = Voltar
history-rp-after = desfaz as alterações feitas depois dele
history-rp-plan = A ponto de ser desfeito
history-rp-plan-count =
    { $count ->
        [one] Voltar a "{ $name }" desfaz 1 mudança:
       *[other] Voltar a "{ $name }" desfaz { $count } mudanças, da mais recente para a mais antiga:
    }
history-rp-name = Nome
history-rp-name-hint = por exemplo antes-do-experimento
history-rp-create = Criar
history-rp-empty = Nenhum ponto ainda. Crie um antes de experimentar algo grande.
history-subtitle = Cada alteração, quem aprovou e o que aconteceu
history-actor-user = { $actor }
history-actor-system = O próprio IbexWall
history-result-committed = Aplicada e mantida
history-result-rolled_back = Desfeita
history-result-pending_confirm = Aguardando confirmação
history-result-failed = Falhou (desfeita)
history-empty-title = Nada foi alterado ainda
history-empty-body = Quando você aplicar uma proteção, ela aparece aqui com um jeito de desfazer.
history-undo = Desfazer esta alteração
history-view = Ver

settings-title = Configurações
settings-subtitle = Aparência, idioma e arquivo de configurações

nav-dns = DNS seguro
dns-title = DNS seguro
dns-subtitle = Criptografe suas consultas DNS e bloqueie rastreadores e domínios maliciosos
dns-tabs-label = Configurações
dns-tab-provider = Provedor
dns-tab-lists = Listas de bloqueio
dns-tab-protection = Proteção
dns-tab-own = Servidores próprios
dns-tab-changed = Alterado, ainda não aplicado
dns-unavailable-title = O DNS seguro não está disponível
dns-unavailable-body = O plugin de DNS seguro não está instalado neste computador.
dns-status-off = O DNS seguro está desligado
dns-status-off-body = O computador envia as consultas DNS pelo servidor da própria rede.
dns-status-pass = Suas consultas DNS estão criptografadas
dns-status-pass-body = O resolvedor local está ativo e responde por este computador.
dns-status-fail = O DNS seguro está ligado, mas não funciona
dns-status-fail-body = O resolvedor local não está respondendo. Revise as opções abaixo ou desligue o recurso.
dns-status-not_applicable = O DNS seguro não se aplica aqui
dns-status-not_applicable-body = Este sistema não usa a configuração com que o DNS seguro funciona.
dns-status-not_assessed = Este sistema ainda não pode ser verificado
dns-status-not_assessed-body = O DNS seguro funciona com o systemd-resolved ou com o NetworkManager. Outras configurações ainda não são suportadas.
dns-status-unknown = Verificando
dns-status-unknown-body = O resultado aparece após a próxima verificação.
dns-status-stale = Suas consultas DNS podem estar bloqueadas
dns-status-stale-body = O DNS seguro foi aplicado para uma configuração de DNS que este computador não usa mais.
dns-provider = Provedor
dns-provider-quad9 = Quad9
dns-provider-quad9-logs = não registra o endereço IP dos usuários
dns-provider-cloudflare = Cloudflare
dns-provider-cloudflare-logs = trunca os endereços IP e os apaga em até 25 horas
dns-jurisdiction = Jurisdição: { $code }
dns-transport = Como as consultas são criptografadas
dns-transport-tls = DNS sobre TLS (recomendado)
dns-transport-https = DNS sobre HTTPS
dns-transport-h3 = DNS sobre HTTPS (HTTP/3)
dns-transport-quic = DNS sobre QUIC
dns-list = Lista de bloqueio
dns-list-none = Nenhuma
dns-list-hagezi-light = HaGeZi Light (menos bloqueios)
dns-list-hagezi-normal = HaGeZi Normal
dns-list-hagezi-pro = HaGeZi Pro (recomendada pelos autores)
dns-list-hagezi-pro-plus = HaGeZi Pro++ (mais bloqueios)
dns-list-hagezi-ultimate = HaGeZi Ultimate (pode quebrar sites)
dns-list-oisd-small = OISD small
dns-list-oisd-big = OISD big
dns-list-stevenblack = StevenBlack unified hosts
dns-enforcement = Recusar DNS sem criptografia
dns-enforcement-body = Nenhum programa consegue enviar consultas DNS em claro ou DoT por fora do DNS seguro.
dns-block-doh = Impedir que os navegadores contornem a proteção
dns-block-doh-body = Pede ao Firefox que mantenha o DNS próprio desligado. Nenhuma configuração do navegador muda sem a sua aprovação.

change-failed-title = O IbexWall não pôde continuar
change-failed-other = A solicitação falhou. Nada foi alterado.
change-waiting = Aguardando autorização. Se o sistema pedir sua senha, digite-a na janela.
notice-dismiss = Fechar
checks-failed = Não foi possível verificar: { $names }. Os resultados mostrados para esses itens podem estar desatualizados.
auth-refused = A mudança não foi autorizada. Ela precisa de um administrador deste computador.
auth-required = Esta mudança precisa da senha de um administrador.
auth-no-agent = Esta mudança precisa de senha, mas nenhuma janela de senha pôde ser exibida. Abra o IbexWall pela sua sessão gráfica ou use sudo ibexctl num terminal.
change-locked = Esta configuração está travada pela sua organização.
change-unreachable = O serviço do IbexWall não está respondendo. Nada foi alterado.

dns-browser-policy = Desligar o DNS cifrado dos próprios navegadores
dns-browser-policy-body = Com a sua aprovação, grava a política que impede Firefox, Chrome, Chromium, Brave e Edge de usar os próprios servidores DoH. Só navegadores instalados neste computador são afetados, e desfazer a mudança remove a política.

dns-provider-adguard = AdGuard DNS
dns-provider-adguard-logs = não processa dados pessoais; apenas estatísticas de uso
dns-provider-dns4eu = DNS4EU (protetivo)
dns-provider-dns4eu-logs = consulte a documentação de privacidade do provedor

dns-counters-title = Desde que o resolvedor iniciou
dns-counter-blocked-list = Domínios bloqueados pela lista
dns-counter-blocked-doh = Tentativas de usar outros servidores DoH
dns-counter-forwarded = Consultas encaminhadas com criptografia
dns-counter-errors = Falhas do upstream
dns-counters-updated = Atualizado { $when }.
dns-counters-not-running = O resolvedor não está respondendo agora.
dns-counters-privacy = Apenas contadores. O IbexWall não registra quais domínios você consulta.

nav-apps = Apps e rede
apps-title = Apps e rede
apps-subtitle = Veja quais programas usam a internet e para onde eles se conectam.
apps-mode-allow = Permitir
apps-mode-allow-body = Acesso livre à internet.
apps-mode-monitor = Monitorar
apps-mode-monitor-body = Acesso livre, mas tudo fica registrado.
apps-mode-ask = Perguntar
apps-mode-ask-body = Você decide a cada destino novo.
apps-mode-block = Bloquear
apps-mode-block-body = Sem acesso à internet.
apps-mode-unavailable = Indisponível enquanto o monitor de conexões está desligado ou o kernel não permite rastrear programas.
apps-mode-unavailable-container = Perguntar não consegue reter as conexões de um contêiner. Permita ou bloqueie.
apps-mode-failed = Não foi possível mudar o modo. Tente de novo.
apps-mode-group = Modo de rede de { $app }
apps-monitor-running = O monitor de conexões está em execução.
apps-monitor-limited = O monitor de conexões está em execução, com uma limitação: { $reason }
apps-monitor-limited-body = Com esse limite, regras por programa (Perguntar, Bloquear) não podem atuar nas conexões dele: ficam em Monitorar. Continuam funcionando: a lista, os totais e as regras por cgroup, como as do Flatpak. O limite vem de uma configuração do próprio sistema; veja o guia de problemas.
apps-monitor-off = O monitor de conexões está desligado: { $reason }
apps-monitor-off-body = Os apps e destinos aparecem aqui quando ele estiver em execução. Nada é bloqueado enquanto ele estiver desligado.
apps-monitor-turn-on = Ligar o monitor de conexões
apps-search = Buscar app
apps-filters = Filtrar apps
apps-filter-all = Todos · { $count }
apps-filter-active = Conectados agora · { $count }
apps-filter-new = Novos · { $count }
apps-list-label = Apps
apps-empty-title = Nenhum app visto ainda
apps-empty-body = Os programas aparecem aqui depois da primeira conexão.
apps-none-match = Nenhum app corresponde à busca.
apps-kind-flatpak = Flatpak
apps-kind-snap = Snap
apps-kind-desktop_app = App
apps-kind-system_service = Serviço do sistema
apps-kind-container = Contêiner
apps-kind-cli = Programa
apps-kind-unknown = Desconhecido
apps-new-badge = Novo
apps-summary =
    { $destinations ->
        [one] 1 destino
       *[other] { $destinations } destinos
    } · { $connections ->
        [one] 1 conexão
       *[other] { $connections } conexões
    }
apps-last-activity = Última atividade { $when }
apps-select = Mostrar detalhes de { $app }
apps-details-title = Detalhes
apps-details-hint = Escolha um app para ver para onde ele se conecta.
apps-package = Pacote: { $name }
apps-exe = Arquivo do programa: { $path }
apps-first-seen = Visto pela primeira vez { $when }
apps-where = Para onde se conecta
apps-no-destinations = Nenhum destino registrado ainda.
apps-no-domain = domínio desconhecido
apps-port = porta { $port }
apps-times =
    { $count ->
        [one] 1 vez
       *[other] { $count } vezes
    }
apps-block-title = Cortar o acesso deste app à rede
apps-block-body = O Flatpak vai iniciar este app sem acesso à rede. Você pode desfazer pelo Histórico.
apps-block-scope = Vale para apps Flatpak instalados para todo o sistema. Apps instalados para um único usuário não podem ser alterados daqui.
apps-block-start = Bloquear acesso à rede
apps-block-enable-failed = Não foi possível ativar o plugin de rede do Flatpak.
apps-block-unavailable = O bloqueio não está disponível neste sistema.
apps-block-other = O bloqueio de um único app chega com o firewall, em uma versão futura.
apps-volume = { $size } em 24 h
apps-traffic-title = Uso nas últimas 24 horas
apps-traffic-label = Dados recebidos e enviados por este app nas últimas 24 horas, a cada 15 minutos
apps-traffic-received = Recebido { $size }
apps-traffic-sent = Enviado { $size }
apps-traffic-none = Nada contado nas últimas 24 horas.
apps-traffic-from = Há 24 horas
apps-traffic-now = Agora
apps-traffic-note = Conta o que passa pela rede, cabeçalhos incluídos, como um contador de rede. Conexões que um app aceita e o tráfego dentro deste computador não entram.
apps-privacy = Tudo o que aparece aqui fica neste computador. Só contagens, horários e totais de bytes são guardados, nunca o que foi enviado.

nav-firewall = Firewall
firewall-title = Firewall
firewall-subtitle = Escolha quem pode chegar a este computador, pelo firewall que o seu sistema já usa.
firewall-manager = Gerenciado por { $manager }
firewall-manager-firewalld = firewalld
firewall-manager-ufw = ufw
firewall-manager-nftables = proteção própria do IbexWall
firewall-status-active = O firewall está ligado
firewall-status-inactive = O firewall está desligado
firewall-status-unknown = O estado do firewall é desconhecido
firewall-switch-on = O firewall está ligado: desligar
firewall-switch-off = O firewall está desligado: ligar
firewall-own-off-hint = Esta é a proteção própria do IbexWall. Para desligá-la, desfaça no Histórico a mudança que a ligou.
firewall-zone = Zona: { $zone }
firewall-inactive-body = Nada está filtrando as conexões que chegam de outros computadores.
firewall-enable-body = As conexões de outros computadores são recusadas, exceto as que você iniciou, o tráfego local, a configuração de rede e os serviços que estão escutando agora, para que a sua sessão atual continue funcionando. As interfaces de contêineres e de VPN são deixadas em paz.
firewall-enable-keep = Manter acessível o que está escutando
firewall-turn-on-body = O { $manager } está instalado, mas desligado, então nada filtra o que chega. O IbexWall pode ligá-lo pelo próprio { $manager }; os serviços que estão escutando agora continuam acessíveis, para sua sessão atual seguir funcionando, e você tem um tempo para manter ou desfazer a mudança.
firewall-allowed-ports = Portas permitidas
firewall-allowed-services = Serviços permitidos
firewall-none = Nenhum
firewall-allowed-summary = Já permitido ({ $count })
firewall-remove = Remover { $what }
firewall-add-title = Permitir uma porta
firewall-port = Porta
firewall-protocol = Protocolo
firewall-allow = Permitir esta porta
firewall-port-invalid = Informe uma porta entre 1 e 65535.
firewall-forms-off = Ligue o firewall primeiro (o cartão acima): até lá não há onde adicionar uma porta.
firewall-port-covered = { $port } já é permitida por esta regra: { $rule }. Ela não precisa de uma regra própria.
firewall-service-title = Permitir um serviço
firewall-service-name = Nome do serviço
firewall-service-allow = Permitir este serviço
firewall-service-invalid = Use letras, números, hífens e sublinhados.
firewall-listening-title = Escutando em todos os endereços
firewall-listening-body = Estes programas aceitam conexões em todas as interfaces de rede. Portas sem regra própria ainda podem estar acessíveis por um serviço ou pelo padrão.
firewall-other-title = Regras lidas, mas não editadas
firewall-profiles-title = Perfil de rede
firewall-profiles-body = Um perfil define o quanto uma rede pode ver deste computador.
firewall-profile-home = Casa
firewall-profile-home-body = Outros dispositivos de casa podem acessar serviços compartilhados.
firewall-profile-work = Trabalho
firewall-profile-work-body = As regras de uma rede de trabalho.
firewall-profile-public = Pública
firewall-profile-public-body = Uma rede que você não controla: só o que você escolheu fica aberto.
firewall-profile-travel = Viagem
firewall-profile-travel-body = Nada entra sem ser pedido. O SSH também fica fechado.
firewall-profile-unavailable = Os perfis precisam do firewalld.
firewall-profile-apply = Mudar para { $profile }
firewall-networks-title = Redes
firewall-network-suggestion = Perfil sugerido: { $profile }
firewall-kind-wired = Cabeada
firewall-kind-wifi_secured = Wi-Fi com senha
firewall-kind-wifi_open = Wi-Fi aberta
firewall-kind-other = Outra
firewall-warning-open-network = Esta rede é aberta: qualquer pessoa por perto pode entrar. O perfil Viagem mantém tudo fechado.
firewall-warning-unknown-network = O IbexWall não conhece este tipo de rede. O perfil Viagem mantém tudo fechado.

prompt-title = { $app } quer acessar a internet
prompt-destination = Destino
prompt-program = Programa
prompt-address = Endereço
prompt-allow = Permitir
prompt-block = Bloquear
prompt-scope-label = Lembrar esta decisão
prompt-scope-always = Sempre, para este app
prompt-scope-destination = Só para este destino
prompt-scope-once = Só desta vez
prompt-countdown = Sem resposta em { $seconds } s, a conexão segue.
prompt-more = Mais { $count } aguardando
prompt-failed = Não foi possível enviar a resposta. Ela pode ter expirado.
risk-reboot-to-revert = Isto não pode ser desfeito até o computador reiniciar. Desfazer a mudança no Histórico não a traz de volta.

nav-assistant = Assistente
assistant-title = Assistente de IA
assistant-subtitle = Alterações que um assistente de IA sugeriu, aguardando a sua decisão
assistant-promise-title = O que um assistente pode e não pode fazer
assistant-promise-propose = Ele pode ler o estado de segurança e sugerir alterações. Não pode aplicar, aprovar nem desfazer nada.
assistant-promise-log = Tudo o que ele faz fica num registro que denuncia a remoção de qualquer linha.
assistant-promise-undo = Toda alteração aprovada por você pode ser desfeita pelo Histórico. Alterações que não podem ser desfeitas nunca são aceitas.
assistant-pending-title = Aguardando você ({ $count })
assistant-decided-title = Já decididas
assistant-empty-title = Nenhuma sugestão ainda
assistant-empty-body = Quando um assistente conectado sugerir uma alteração, ela aparece aqui. Nada é aplicado até você aprovar.
assistant-from = Sugerida por { $client } (uma IA)
assistant-would-do = O que mudaria
assistant-says = Escrito pela IA, não verificado pelo IbexWall
assistant-reversible-immediate = Pode ser desfeita na hora
assistant-reversible-reboot = Pode ser desfeita após reiniciar
assistant-confirm-needed = Você terá alguns segundos para confirmar depois de aplicada.
assistant-approve = Aprovar e aplicar
assistant-reject = Rejeitar
assistant-status-pending = Aguardando
assistant-status-approved = Aprovada
assistant-status-rejected = Rejeitada
assistant-status-expired = Expirada
assistant-stale = O plano mudou desde que foi sugerido, então nada foi aplicado. Peça ao assistente para sugerir de novo.
assistant-failed = Não foi possível enviar a decisão. A sugestão pode ter expirado.

dns-own-title = Seus próprios servidores DNS
dns-own-body = Use um resolvedor em que você confia ou que precisa usar: o roteador, o servidor da empresa ou o DNS da sua VPN. O resto das consultas continua criptografado.
dns-network-title = Sua rede oferece servidores DNS
dns-network-body = O DNS seguro não usa esses servidores sozinho, então nada muda nas suas consultas até você escolher.
dns-network-use = Usar { $address }
dns-plain-warning = As consultas direcionadas a { $servers } vão sem criptografia para esse servidor local; qualquer pessoa nessa rede pode lê-las.
dns-own-enable = Usar meus servidores em vez de um provedor
dns-own-primary = Primeiro servidor (endereço IP)
dns-own-secondary = Segundo servidor, usado se o primeiro não responder (opcional)
dns-own-transport = Como é acessado
dns-own-plain = Sem criptografia (somente rede local)
dns-own-tls = Criptografado (DNS sobre TLS)
dns-own-name = Nome no certificado do servidor
dns-own-order = O primeiro servidor responde; o segundo assume quando ele não consegue.
dns-own-split-title = Domínios internos
dns-own-split-body = Nomes sob esses domínios (por exemplo, os da sua empresa) vão para outro servidor local; todo o resto usa os servidores acima.
dns-own-domains = Domínios, separados por vírgula
dns-own-route = Servidor para esses domínios (endereço IP)
dns-own-problem-primary = Informe o primeiro servidor.
dns-own-problem-address = Um dos endereços não é um IP válido.
dns-own-problem-public-plain = DNS sem criptografia só é permitido para endereços da sua própria rede. Use a opção criptografada para servidores públicos.
dns-own-problem-name = Um servidor criptografado precisa do nome do certificado dele.
dns-own-problem-domain = Um dos domínios não é válido.
dns-own-problem-route = Informe o servidor dos domínios internos.
dns-own-problem-route-server = O servidor dos domínios internos precisa ser um endereço da sua própria rede.

connect-title = Conectar uma IA
connect-body = Escolha o programa que você usa, cole o texto abaixo nas configurações dele e depois defina o que ele pode fazer. A IA lê o estado da sua segurança; ela nunca aplica uma mudança sozinha.
connect-client = Programa
connect-client-claude-code = Claude Code
connect-client-opencode = OpenCode
connect-client-vscode = VS Code
connect-client-cursor = Cursor
connect-client-gemini-cli = Gemini CLI
connect-card-remote = Neste computador ou pela rede
connect-card-local = Só neste computador
connect-paste = Coloque isto em { $where }:
connect-copy = Copiar
connect-copied = Copiado
connect-allow-title = O que ela pode fazer
connect-allow-body = Sem uma escolha aqui, uma IA só pode ler sua nota e seus achados.
connect-preset = Permitido
connect-preset-read = Somente ler
connect-preset-plan = Ler e planejar
connect-preset-propose = Ler, planejar e sugerir mudanças
connect-preset-read-body = Ela vê sua nota, os achados e os eventos recentes, e nada além disso.
connect-preset-plan-body = Ela também pode mostrar o que uma mudança faria, sem fazê-la.
connect-preset-propose-body = Ela também pode deixar uma sugestão aqui para você aprovar ou rejeitar. Quem decide é você; ela nunca aplica nada.
remote-title = Acessar o IbexWall de outro computador
remote-body = Desligado por padrão. Ligado, uma IA em outra máquina pode se conectar por uma conexão criptografada, mas só com uma chave que você cria aqui.
remote-on = Ligado, escutando em { $listen }
remote-off = Desligado
remote-tokens-title = Chaves
remote-tokens-none = Nenhuma chave ainda.
remote-expires = expira em { $day }
remote-no-expiry = não expira
remote-revoke = Remover
remote-revoke-body = Remover uma chave faz com que ela pare de funcionar na hora. Revise a mudança abaixo.
remote-new-title = Criar uma chave
remote-new-name = Para que serve
remote-new-expires = Deixa de funcionar em
remote-new-secret = Seu próprio segredo (opcional)
remote-new-secret-help = Deixe vazio para gerarmos um forte para você. Se escolher um, use ao menos 24 letras, números, - ou _, com bastante variedade.
remote-new-make = Criar a chave
remote-new-failed = Não foi possível criar a chave. Confira o nome e o segredo.
remote-token-once = Copie esta chave agora. Ela não aparece de novo e o IbexWall guarda só uma impressão dela.
remote-token-env = No outro computador, guarde-a na variável de ambiente IBEXWALL_MCP_TOKEN, nunca em um arquivo que você compartilha.
remote-token-review = Revise a mudança abaixo para deixar esta chave entrar.
remote-switch-title = Ligar ou desligar
remote-tls = Só fala criptografado (TLS). Crie o certificado acima antes.
remote-listen = Escutar em
remote-listen-help = 127.0.0.1 mantém no próprio computador. Use 0.0.0.0 com uma porta para deixar outros computadores entrarem.
remote-turn-on = Ligar
remote-turn-off = Desligar
remote-url = Endereço para o outro computador: { $url }
remote-cert-title = Certificado
remote-cert-body = O outro computador confirma que fala com este por meio deste certificado. O IbexWall o cria aqui, válido por um ano.
remote-cert-fingerprint = Impressão digital. Confira no outro computador antes de confiar no certificado:
remote-cert-hosts = O endereço DESTE computador, como o outro vai digitá-lo
remote-cert-hosts-help = O outro computador se conecta a este endereço e o confere com o certificado; use o IP ou o nome deste computador, não o do outro. Por exemplo: 192.168.1.20, mcp.casa.example. Separe com vírgulas.
remote-cert-make = Criar o certificado
remote-cert-replace = Substituir o certificado
remote-cert-never-shown = A chave privada é criada quando você aplica a mudança. Ela nunca é mostrada e só o servidor MCP consegue lê-la.
detected-use = Usar esta sugestão
detected-review = Revisar a mudança sugerida
scan-now = Varrer agora
scan-every = Repetir
scan-hourly = A cada hora
scan-daily = Todo dia
scan-weekly = Toda semana
scan-schedule = Agendar
scan-check-again = Verificar de novo

nav-hardening = Hardening
hardening-title = Hardening
hardening-subtitle = Configurações recomendadas por guias de segurança publicados. Veja de onde vem cada uma e o que ela pode quebrar, escolha, revise e aplique; toda mudança pode ser desfeita.
hardening-count = { $applied } de { $total } configurações recomendadas já estão aplicadas.
hardening-area-kernel = Kernel
hardening-area-memory = Memória
hardening-area-filesystem = Arquivos e montagens
hardening-area-network = Rede
hardening-status-applied = Aplicada
hardening-applied-summary = { $count } já em vigor
hardening-status-open = Não aplicada
hardening-status-unknown = Não se aplica aqui
hardening-risk-low = Risco baixo
hardening-risk-medium = Pode afetar alguns programas
hardening-risk-high = Pode quebrar coisas
hardening-breaks = Pode quebrar:
hardening-sources = De:
hardening-more = Mais sobre esta configuração
hardening-applied = Aplicado. { $count } mudanças estão em vigor.
hardening-undo = Desfazer tudo
hardening-undone = Todas as mudanças foram desfeitas.
hardening-stopped = A mudança de { $plugin } não ficou, então o resto não foi aplicado.
language-system = Idioma do sistema ({ $language })
nav-compliance = Conformidade
compliance-title = Conformidade
compliance-subtitle = Os controles de cada norma, verificados contra o que esta máquina mede hoje.
compliance-profiles = Normas
compliance-empty = Nenhum perfil de conformidade está instalado.
compliance-controls = { $count } controles
compliance-evaluated = Avaliado { $when }
compliance-doc = Onde é explicado
compliance-reevaluate = Reavaliar
compliance-apply-missing = Aplicar o que falta ({ $count })
compliance-apply-note = Abre uma revisão com todas as correções que estes controles oferecem. Nada muda até você aplicar; controles sem correção de um clique continuam listados para fazer à mão.
compliance-attest = Confirmo que isto vale
compliance-except = Registrar uma exceção
compliance-attest-help = Diga quem responde por este controle e o que vale. Fica guardado com o relatório e aparece nele.
compliance-except-help = Diga quem aceita o risco e por quê. Termina na data escolhida, e o controle conta como exceção, nunca como conforme.
compliance-owner = Quem responde
compliance-attest-text = O que vale
compliance-except-text = Por que é aceito
compliance-expiry-required = Termina em (obrigatório)
compliance-expiry-optional = Termina em (opcional)
compliance-save = Salvar
compliance-answer-invalid = Preencha quem, o texto e uma data que ainda não passou.
compliance-answer-expiry = Uma exceção precisa de data de término.
compliance-needs-answer = Uma pessoa precisa responder este: nenhuma verificação o mede.
compliance-complete = { $percent }% dos controles estão em ordem
compliance-status-compliant = Conforme
compliance-status-non-compliant = Não conforme
compliance-status-not-assessed = Não avaliado
compliance-status-needs-attestation = Precisa de atestação
compliance-status-not-applicable = Não se aplica
compliance-status-excepted = Com exceção
compliance-not-certified = Conformidade significa que os controles técnicos mapeados valem, não uma certificação: a certificação vem de uma auditoria independente.

## Organisation (managed mode)
nav-organisation = Organização
org-title = Organização
org-subtitle = O que a organização que gerencia este computador definiu e o que ela recebe.
org-empty = Nenhuma política de organização está aplicada neste computador.
org-managed = Gerenciado pela sua organização
org-synced = As configurações abaixo vêm de uma política assinada pela sua organização. Elas são aplicadas localmente; nada é buscado na internet.
org-notice = Você continua vendo todas as mudanças no Histórico, e as configurações travadas seguem valendo sem conexão.
org-rules = Configurações travadas
org-locked = Travada
org-whats-sent = O que a organização recebe
org-sent = Enviado nos relatórios
org-sent-posture = Pontuação de segurança e proteções
org-sent-findings = Achados em aberto por gravidade
org-sent-versions = Versões dos pacotes instalados
org-sent-audit = Mudanças feitas e quem as fez
org-never = Nunca enviado
org-never-browsing = Sites visitados ou histórico de DNS
org-never-files = Seus arquivos ou os nomes deles
org-never-screen = Sua tela
org-never-keystrokes = O que você digita
settings-managed-title = Organização
settings-managed-yes = Uma organização gerencia este computador com uma política assinada. Algumas configurações estão travadas.
settings-managed-no = Este computador não é gerenciado por uma organização. Se a sua empresa usa o IbexWall, o administrador dela aplica uma política assinada, e então esta seção e a tela Organização mostram o que ela define.
settings-managed-open = Abrir a tela Organização

## What is missing
missing-title = O que algumas proteções precisam
missing-body = Essas proteções estão ligadas e precisam de um programa que não está instalado. O IbexWall não instala nada: copie o comando e execute-o num terminal. O cartão acompanha quando o banco de dados de pacotes muda.
missing-copy = Copiar o comando
missing-copied = Copiado

## First run
welcome-step = Passo { $step } de { $total }
welcome-intro-title = Boas-vindas ao IbexWall
welcome-intro-body = O IbexWall verifica como este computador está protegido e ajuda você a mudar isso: o firewall, o DNS seguro, as atualizações, as contas e mais. Toda mudança é mostrada antes de acontecer e pode ser desfeita no Histórico.
welcome-intro-password = Mudanças no sistema precisam de um administrador: seu desktop pede sua senha e a lembra por alguns minutos.
welcome-intro-admins = Um administrador pode deixar contas escolhidas mudarem o IbexWall sem senha, incluindo-as no grupo ibexwall-admins. Ninguém está nele até alguém ser incluído.
welcome-intro-local = Tudo fica neste computador. O IbexWall não envia nada para lugar nenhum.
welcome-check-title = Uma primeira verificação
welcome-check-body = O IbexWall olha as proteções que estão ligadas e dá uma pontuação. Ele só lê; nada é alterado.
welcome-check-run = Verificar agora
welcome-check-again = Verificar de novo
welcome-check-score = Sua pontuação é { $score } de 100. A Visão geral mostra o que a aumentaria.
welcome-protect-title = Ligar proteções
welcome-protect-body = Estas proteções leem e avisam; não mudam nada até você pedir. Escolha as que quer ligar; sua senha é pedida uma vez.
welcome-protect-none = As proteções recomendadas já estão ligadas.
welcome-protect-turn-on = Ligar as selecionadas
welcome-protect-done = { $count ->
    [one] Uma proteção foi ligada.
   *[other] { $count } proteções foram ligadas.
}
welcome-missing-title = O que falta
welcome-missing-body = Algumas proteções precisam de um programa que não está instalado. O IbexWall não instala nada por conta própria; aqui estão os comandos, se você quiser. Dá para fazer isso depois pela Visão geral.
welcome-organisation-title = Se uma organização gerencia este computador
welcome-organisation-body = No trabalho, um administrador pode gerenciar o IbexWall com uma política assinada. Aí algumas configurações ficam travadas, e Configurações e a tela Organização mostram o que a organização definiu e o que ela recebe. Em casa, nada muda.
welcome-nav = Passos de boas-vindas
welcome-back = Voltar
welcome-skip = Pular
welcome-next = Avançar
welcome-finish = Concluir
settings-welcome-title = Boas-vindas
settings-welcome-body = Veja de novo os primeiros passos: a verificação, as proteções para ligar e o que falta.
settings-welcome-open = Mostrar as boas-vindas
settings-backup-title = Arquivo de configurações
settings-backup-body = Salve as configurações do IbexWall em um arquivo ou leia-as de um. Importar nunca altera este computador: você revisa e aplica em cada tela.
settings-backup-export = Salvar em um arquivo
settings-backup-saved = Salvo em { $path }
settings-backup-choose = Escolher um arquivo para importar
settings-backup-preview = O que este arquivo mudaria
settings-backup-same = O arquivo é igual a este computador. Não há nada para importar.
settings-backup-setting = { $plugin }: { $key }
settings-backup-plugin-on = { $plugin }: ativar
settings-backup-plugin-off = { $plugin }: desativar
settings-backup-locked = Bloqueado pela sua organização, mantido como está: { $key }
settings-backup-import = Importar
settings-backup-done = Importado. Nada neste computador mudou ainda: revise cada tela e aplique o que quiser.
settings-backup-invalid = Este arquivo não pode ser importado: { $reason }
settings-backup-too-large = Este arquivo é grande demais para ser um arquivo de configurações do IbexWall.
settings-snapshots-title = Snapshots do sistema
settings-snapshots-body = Antes de uma mudança com risco, o IbexWall pede ao snapper um snapshot do sistema, e outro depois dela. Se o primeiro falhar, nada é alterado. A restauração é feita com o snapper.
settings-snapshots-unavailable = Indisponível neste computador: { $reason }
panel-system-snapshot = Um snapshot do sistema é criado antes. Se um snapshot falhar, o IbexWall para ali.
change-snapshot-failed = Nada foi alterado: o snapshot do sistema falhou ({ $reason }). Para aplicar sem ele, desative os snapshots do sistema em Configurações.
change-snapshot-failed-partial = O snapshot do sistema falhou ({ $reason }), então esta mudança não foi feita. As anteriores estão aplicadas.
change-snapshot-after-failed = A mudança está feita, mas o snapshot posterior falhou: { $reason }
history-snapshot = Snapshots do sistema { $pre } e { $post }
history-snapshot-open = Snapshot do sistema { $pre }; o posterior falhou
dns-unsupported-title = O DNS seguro ainda não pode ser aplicado neste computador
dns-unsupported-body = Ele funciona com o systemd-resolved, ou com o NetworkManager gravando o /etc/resolv.conf, e este computador trata o DNS de outra forma. O IbexWall não faz essa troca por você. O guia explica o que é suportado.
dns-unsupported-recheck = Verificar novamente
dns-stale-title = Desfaça as mudanças do DNS seguro
dns-stale-body = As mudanças continuam aplicadas, inclusive o bloqueio do DNS sem criptografia, se você o escolheu. No Histórico, desfaça as mudanças do DNS seguro, da mais recente para a mais antiga. Depois você pode configurá-lo de novo.
dns-stale-history = Abrir o Histórico
