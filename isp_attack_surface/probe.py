"""Sondagem: portas, banners, HTTP, painéis e arquivos que vazam."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from . import net
from .catalog import PANEL_PATHS, PORTS
from .model import CertInfo, PanelHit, SecretHit, Service, WebProbe

_VERSION_RE = re.compile(r"([A-Za-z][\w.\-]*/?\d+\.\d+[\w.\-]*)")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_TECH_HINTS = {
    "WordPress": (r"/wp-content/|/wp-includes/|name=\"wordpress\"", "cms"),
    "Laravel": (r"laravel_session|laravel", "framework"),
    "Django": (r"csrfmiddlewaretoken", "framework"),
    "Next.js": (r"/_next/static|__NEXT_DATA__", "framework"),
    "React": (r"react\.production|data-reactroot", "frontend"),
    "Vue": (r"data-v-|vue\.runtime", "frontend"),
    "jQuery": (r"jquery[\.\-]\d", "frontend"),
    "Bootstrap": (r"bootstrap[\.\-]\d|getbootstrap\.com", "ui"),
    "Mikrotik": (r"MikroTik|RouterOS|webfig", "rede"),
    "UniFi": (r"unifi|ubiquiti", "rede"),
    "pfSense": (r"pfSense", "rede"),
    "cPanel": (r"cPanel", "hosting"),
    "WHMCS": (r"WHMCS", "faturamento"),
    "Grafana": (r"grafana", "monitoramento"),
    "phpMyAdmin": (r"phpMyAdmin", "banco"),
    "Tomcat": (r"Apache Tomcat", "devops"),
    "Jenkins": (r"Jenkins", "ci"),
}


def classify_banner(port: int, banner: str) -> Tuple[str, bool]:
    """(produto_detectado, vaza_versao_no_banner)."""
    if not banner:
        return "", False
    head = banner.splitlines()[0][:200]
    leaks = bool(_VERSION_RE.search(head)) and port not in (80, 443)
    product = ""
    for label, regex in (("Mikrotik", r"MikroTik|RouterOS"),
                         ("Mikrotik", r"dropbear.*RouterOS"),
                         ("OpenSSH", r"OpenSSH"),
                         ("ProFTPD", r"ProFTPD"),
                         ("vsFTPd", r"vsFTPd"),
                         ("Pure-FTPd", r"Pure-FTPd"),
                         ("Postfix", r"Postfix|ESMTP Postfix"),
                         ("Exim", r"Exim"),
                         ("Dovecot", r"Dovecot"),
                         ("Apache", r"Apache"),
                         ("nginx", r"nginx"),
                         ("lighttpd", r"lighttpd"),
                         ("Redis", r"REDIS|redis_version"),
                         ("MySQL", r"MySQL"),
                         ("MariaDB", r"MariaDB"),
                         ("MongoDB", r"MongoDB"),
                         ("Miniservd", r"MiniServ"),
                         ("Dropbear", r"Dropbear")):
        if re.search(regex, head):
            product = label
            break
    if not product:
        service = PORTS.get(port, "")
        product = f"{service} ({head[:40]})" if service else head[:40]
    return product, leaks


def scan_ports(host: str, ip: Optional[str] = None, ports: Optional[List[int]] = None,
               workers: int = 32, timeout: float = 2.5) -> List[Service]:
    target_ip = ip or host
    wanted = ports or sorted(PORTS)
    found: List[Service] = []

    def check(port: int) -> Optional[Service]:
        if not net.tcp_connect(target_ip, port, timeout):
            return None
        banner = net.grab_banner(target_ip, port, timeout=min(timeout, 3.0))
        product, leak = classify_banner(port, banner)
        return Service(host=host, ip=target_ip, port=port, service=PORTS.get(port, "?"),
                       product=product, banner=banner[:400], version_leak=leak)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for result in pool.map(check, wanted):
            if result:
                found.append(result)
    found.sort(key=lambda s: s.port)
    return found


def check_tls(host: str, port: int = 443) -> CertInfo:
    info = CertInfo(host=f"{host}:{port}")
    data, error = net.tls_cert_info(host, port)
    if not data or not data["cert"]:
        info.error = error or "sem-certificado"
        info.tls_versions = net.negotiate_versions(host, port)
        return info
    cert = data["cert"]

    def dn(parts) -> str:
        out = []
        for rgroup in parts or ():
            for key, value in rgroup:
                if key in ("commonName", "organization"):
                    out.append(value)
        return ", ".join(out)

    info.subject = dn(cert.get("subject"))
    info.issuer = dn(cert.get("issuer"))
    info.not_before = cert.get("notBefore", "")
    info.not_after = cert.get("notAfter", "")
    info.san = [v for k, v in (cert.get("subjectAltName") or ()) if k == "DNS"]
    info.self_signed = info.subject and info.subject == info.issuer
    versions = net.negotiate_versions(host, port)
    info.tls_versions = versions or ([data.get("version")] if data.get("version") else [])
    if info.not_after:
        from datetime import datetime

        fmt_candidates = ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%SZ")
        parsed = None
        for fmt in fmt_candidates:
            try:
                parsed = datetime.strptime(info.not_after.replace("GMT", "Z"), fmt)
                break
            except ValueError:
                continue
        if parsed:
            info.days_left = (parsed - datetime.utcnow()).days
    return info


def probe_http(host: str, prefer_https: bool = True, timeout: float = 9.0,
               max_body: int = 120_000) -> List[WebProbe]:
    """Sonda 80 e 443 e devolve o que respondeu (sem escolher favorito ainda)."""
    probes: List[WebProbe] = []
    schemes = ["https", "http"] if prefer_https else ["http", "https"]
    for scheme in schemes:
        url = f"{scheme}://{host}/"
        resp = net.fetch(url, timeout=timeout, max_body=max_body)
        probe = WebProbe(host=host, scheme=scheme, url=url, status=resp.status,
                         final_url=resp.url, server=resp.headers.get("server", ""),
                         powered_by=resp.headers.get("x-powered-by", ""),
                         body_len=len(resp.body), error=resp.error)
        if resp.status is None:
            probes.append(probe)
            continue
        body = resp.text[:max_body]
        match = _TITLE_RE.search(body)
        probe.title = re.sub(r"\s+", " ", match.group(1)).strip()[:180] if match else ""
        headers = resp.headers
        probe.security_headers = {k: headers[k] for k in
                                  ("strict-transport-security", "content-security-policy",
                                   "x-frame-options", "x-content-type-options",
                                   "referrer-policy", "permissions-policy") if k in headers}
        cookies = headers.get("set-cookie", "")
        if cookies:
            probe.cookie_flags = {"present": {"secure": "secure" in cookies.lower(),
                                              "httponly": "httponly" in cookies.lower()}}
        text_lower = body.lower()
        probe.tech = [label for label, (regex, _kind) in _TECH_HINTS.items()
                      if re.search(regex, text_lower)]
        probe.body_snippet = text_lower[:600]
        probe.redirects = 1 if probe.final_url != url else 0
        probes.append(probe)
    return probes


def find_panels(host: str, base_url: str, timeout: float = 8.0,
                limit: int = 18) -> List[PanelHit]:
    hits: List[PanelHit] = []
    paths = list(PANEL_PATHS)

    def check(path: str) -> Optional[PanelHit]:
        if path == "/":
            return None
        url = base_url.rstrip("/") + path
        resp = net.fetch(url, timeout=timeout, max_body=60_000)
        if resp.status is None or resp.status >= 500:
            return None
        name, family, regex = PANEL_PATHS[path]
        body = resp.text[:4000].lower()
        if path.endswith((".env", ".git/config")) and resp.status != 200:
            return None
        evidence = ""
        if not regex and resp.status not in (200, 401, 403, 307):
            # Sem assinatura de conteúdo, só status de existência conta
            # (404 não é achado — evita falso positivo tipo /backup.sql).
            return None
        if regex and not re.search(regex, body):
            # Caminho existe mas não parece o painel esperado.
            if resp.status not in (200, 401, 403, 307):
                return None
            if resp.status == 200 and len(body) < 40:
                return None
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
        evidence = (m.group(1).strip()[:90] if m else "") or f"HTTP {resp.status}"
        auth_wall = resp.status in (401, 403) or bool(re.search(r"senha|password|login", body[:4000]))
        return PanelHit(host=host, path=path, url=url, status=resp.status, name=name,
                        family=family, auth_wall=auth_wall, evidence=evidence)

    with ThreadPoolExecutor(max_workers=12) as pool:
        for hit in pool.map(check, paths):
            if hit:
                hits.append(hit)
    hits.sort(key=lambda h: (-h.status, h.path))
    return hits[:limit]


SECRETS_PATHS = {
    "/.env": "env",
    "/.env.local": "env",
    "/.env.production": "env",
    "/config.php": "config",
    "/wp-config.php": "config",
    "/.git/config": "git",
    "/composer.json": "composer",
    "/package.json": "node",
    "/phpinfo.php": "info",
    "/info.php": "info",
    "/server-status": "apache-status",
    "/server-info": "apache-status",
    "/actuator/env": "spring",
    "/actuator/health": "spring",
    "/openapi.json": "openapi",
    "/api/openapi.json": "openapi",
    "/swagger-ui.html": "swagger",
    "/metrics": "metrics",
    "/debug/default/view": "yii-debug",
    "/.well-known/security.txt": "security-txt",
    "/robots.txt": "robots",
    "/sitemap.xml": "sitemap",
    "/backup.sql": "backup",
    "/db.sql.gz": "backup",
}


def find_secrets(host: str, base_url: str, timeout: float = 7.0) -> List[SecretHit]:
    hits: List[SecretHit] = []

    def check(item: tuple[str, str]) -> Optional[SecretHit]:
        path, kind = item
        resp = net.fetch(base_url.rstrip("/") + path, timeout=timeout, max_body=20_000)
        if resp.status != 200:
            return None
        snippet = re.sub(r"\s+", " ", resp.text[:300]).strip()
        return SecretHit(host=host, path=path, status=resp.status, kind=kind,
                         evidence=snippet[:180])

    with ThreadPoolExecutor(max_workers=10) as pool:
        for hit in pool.map(check, SECRETS_PATHS.items()):
            if hit:
                hits.append(hit)
    return hits
