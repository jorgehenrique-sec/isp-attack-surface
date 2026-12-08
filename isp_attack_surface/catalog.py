"""Catálogos de portas, assinaturas de painel e palavras do nicho ISP."""

from __future__ import annotations

# Porta -> nome canônico. Ordem = ordem de scan; "risky" pesa no risco.
PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 69: "tftp",
    80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc",
    139: "netbios", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 514: "syslog", 587: "submission", 636: "ldaps",
    873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks",
    1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs", 2082: "cpanel",
    2083: "cpanel-ssl", 2086: "whm", 2087: "whm-ssl", 2181: "zookeeper",
    2222: "directadmin", 2375: "docker", 2376: "docker-tls", 3000: "grafana",
    3128: "squid", 3306: "mysql", 3389: "rdp", 4444: "metasploit",
    4505: "ipsec-nat", 5000: "upnp-dev", 5060: "sip", 5432: "postgres",
    5601: "kibana", 5672: "amqp", 5800: "vnc", 5900: "vnc", 5984: "couchdb",
    6379: "redis", 6443: "kubernetes", 7001: "weblogic", 8000: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8083: "cpanel-alt", 8086: "influxdb",
    8090: "http-alt", 8181: "tomcat", 8291: "mikrotik-winbox",
    8443: "https-alt", 8834: "mcmyadmin", 8880: "http-alt",
    8888: "http-alt", 9000: "sonarqube", 9090: "prometheus",
    9092: "kafka", 9100: "jetdirect", 9200: "elasticsearch",
    9300: "elasticsearch-cl", 9418: "git", 9443: "plesk",
    10000: "webmin", 11211: "memcached", 15672: "rabbitmq-mgmt",
    27017: "mongodb", 50000: "sap",
}

# Portas que, abertas pro mundo, quase sempre são erro de config em ISP.
RISKY_PORTS = {
    23: "Telnet à vista: credencial em texto puro na rede do cliente.",
    21: "FTP anônimo/exposto: lista o diretório do CPE e do billing.",
    445: "SMB público é quase sempre esquecimento.",
    3389: "RDP direto na internet pede NLA e IP fixo de operação.",
    3306: "MySQL escutando fora do túnel.",
    5432: "Postgres escutando fora do túnel.",
    1433: "MSSQL escutando fora do túnel.",
    5900: "VNC sem criptografia nativa.",
    5800: "VNC sem criptografia nativa.",
    6379: "Redis sem senha é execução quase livre.",
    27017: "MongoDB exposto.",
    9200: "Elasticsearch público vaza log de tudo.",
    11211: "Memcached público é cache de sessão sem auth.",
    2375: "Docker API sem TLS controla o host.",
    8291: "Winbox aberto entrega o Mikrotik inteiro.",
    2082: "cPanel HTTP puro.",
    2086: "WHM HTTP puro.",
    2222: "DirectAdmin HTTP puro.",
    10000: "Webmin HTTP puro.",
    69: "TFTP costuma ser do provisionamento do CPE — checar ACL.",
    2049: "NFS público monta filesystem de backup.",
    873: "rsync público copia o backup inteiro.",
}

# Assinaturas de painel de gerência: caminho -> (nome, família, regex no corpo/título).
PANEL_PATHS: dict[str, tuple[str, str, str]] = {
    "/": ("raiz", "site", ""),
    "/admin": ("Admin genérico", "painel", "login|entrar|dashboard|administrator"),
    "/login": ("Login", "painel", ""),
    "/manager/html": ("Tomcat Manager", "devops", "tomcat"),
    "/phpmyadmin": ("phpMyAdmin", "banco", "phpmyadmin|mysqldump"),
    "/phpMyAdmin": ("phpMyAdmin", "banco", "phpmyadmin"),
    "/wp-login.php": ("WordPress login", "cms", "wordpress"),
    "/administrator": ("Joomla admin", "cms", "joomla"),
    "/webfig": ("Mikrotik WebFig", "rede", "mikrotik|routeros|webfig"),
    "/winbox": ("Mikrotik Winbox", "rede", "mikrotik"),
    "/unifi": ("UniFi Controller", "rede", "unifi|ubiquiti"),
    "/pmp": ("pfSense status", "rede", "pfsense"),
    "/status_router.php": ("pfSense/Mikrotik status", "rede", ""),
    "/solr": ("Solr", "devops", "solr"),
    "/grafana": ("Grafana", "monitoramento", "grafana"),
    "/kibana": ("Kibana", "monitoramento", "kibana"),
    "/prometheus": ("Prometheus", "monitoramento", "prometheus"),
    "/zabbix": ("Zabbix", "monitoramento", "zabbix"),
    "/cacti": ("Cacti", "monitoramento", "cacti"),
    "/librenms": ("LibreNMS", "monitoramento", "librenms"),
    "/thruk": ("Thruk/Nagios", "monitoramento", "thruk|nagios"),
    "/nagios": ("Nagios", "monitoramento", "nagios"),
    "/check_mk": ("Checkmk", "monitoramento", "check_mk"),
    "/speedtest": ("Speedtest self-hosted", "isp", "speedtest|ookla"),
    "/ookla": ("Ookla", "isp", "ookla"),
    "/lg": ("Looking Glass", "isp", "looking glass"),
    "/looking-glass": ("Looking Glass", "isp", "looking glass"),
    "/biling": ("Billing", "faturamento", ""),
    "/whmcs": ("WHMCS", "faturamento", "whmcs"),
    "/blesta": ("Blesta", "faturamento", "blesta"),
    "/hostbill": ("HostBill", "faturamento", "hostbill"),
    "/clientarea": ("Client Area", "faturamento", "clientarea|client area"),
    "/cliente": ("Área do cliente", "faturamento", "cliente"),
    "/billing": ("Billing", "faturamento", "billing|fatura"),
    "/radius": ("RADIUS panel", "isp", "radius|freeradius"),
    "/daloRADIUS": ("daloRADIUS", "isp", "dalo radius|dalaradius"),
    "/noc": ("NOC", "isp", "noc"),
    "/mail": ("Webmail", "email", "roundcube|snappymail|horde|soGo|zimbra"),
    "/roundcube": ("Roundcube", "email", "roundcube"),
    "/SnappyMail": ("SnappyMail", "email", "snappymail"),
    "/zimbra": ("Zimbra", "email", "zimbra"),
    "/mdaemon": ("MDaemon", "email", "mdaemon"),
    "/phpinfo.php": ("phpinfo", "divulgação", "php info|phpinfo"),
    "/server-status": ("Apache server-status", "divulgação", "apache"),
    "/server-info": ("Apache server-info", "divulgação", "apache"),
    "/.env": ("Arquivo .env", "divulgação", "app_key|db_host|app_env"),
    "/.git/config": ("Repositório git exposto", "divulgação", "\\[core\\]"),
    "/backup.sql": ("Backup SQL", "divulgação", ""),
    "/db.sql": ("Backup SQL", "divulgação", ""),
    "/api": ("API", "api", ""),
    "/api/v1": ("API v1", "api", ""),
    "/swagger-ui.html": ("Swagger UI", "api", "swagger"),
    "/openapi.json": ("OpenAPI", "api", "openapi"),
    "/redoc": ("Redoc", "api", "redoc"),
    "/graphql": ("GraphQL", "api", "graphql"),
    "/actuator/health": ("Spring actuator", "devops", "status"),
    "/metrics": ("Endpoint /metrics", "devops", ""),
    "/debug": ("Debug", "devops", ""),
    "/console": ("Console", "devops", ""),
    "/_all_dbs": ("CouchDB listagem", "banco", "couch"),
    "/solr/admin/info/system": ("Solr system info", "devops", ""),
}

# Fontes passivas de subdomínio, em ordem de custo/latência.
CT_SOURCES = (
    "https://crt.sh/?q={domain}&output=json",
    "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
)

# Palavras que aparecem no mundo real de ISP/Telecom BR.
ISP_WORDS = """
www mail email smtp imap pop pop3 webmail ns1 ns2 ns3 dns dns1 dns2 mx
vpn ssl ovpn anyconnect pptp l2tp ipsec cpe cpe-manager radius auth aaa
billing fatura financeiro financeiro faturamento cliente clientes clientarea
areacliente portal autenticacao login sso id identity idp keycloak
speedtest speedtest-server ookla lg lookingglass looking-glass looking glass
noc monitor monitoring grafana prometheus zabbix nagios checkmk libre nms
mikrotik winbox webfig router routers bng cmts pcrf pcf hss pcscf ims voip sip
pbx asterisk freeswitch freepbx switch core edge dist access agendamento
api api-docs dev api-dev stag staging hom hml qa test teste demo lab sandbox
ftp ftp2 sftp backup bak nas storage cdn cache proxy squid haproxy lb vip
gateway gw firewall fw pfsense opnsense unifi ubiquiti mikrotik-router
status uptime graf-zabbix whoami whois about institucional site blog
suporte helpdesk ticket tickets glpi osclass jira redmine gitlab gitea
jenkins ci cd registry docker k8s kube rancher portainer argocd vault
docs wiki kb base-conhecimento knowledge pdf static assets img images
video tv iptv stream media vod encoder origin edge-cache tr069 acs
provisionamento provisioning dhcp pxe tftp syslog netflow sflow collector
erp erp-prod crm whatsapp chat bot webhook websocket ws socket realtime
extranet intranet office oa rh dp comercial vendas marketing
"""


def isp_words() -> list[str]:
    out = []
    for chunk in ISP_WORDS.split():
        if chunk and chunk not in out:
            out.append(chunk)
    return sorted(set(out))
