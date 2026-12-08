"""Motor de risco: cada regra devolve findings e pontua a superfície."""

from __future__ import annotations

import math
from typing import Dict, List

from .catalog import PORTS, RISKY_PORTS
from .model import ScanResult

SEVERITY_WEIGHT = {"critical": 25, "high": 14, "medium": 7, "low": 3, "info": 1}
# Limite por categoria, para um host só não domina o relatório inteiro.
CATEGORY_CAP = {"exposure": 40, "protocol": 25, "tls": 30,
                "web": 25, "disclosure": 18, "sprawl": 12, "dns": 12}

GRADE_BANDS = ((12, "A"), (28, "B"), (46, "C"), (68, "D"))


def grade_for(score: int) -> str:
    for limit, letter in GRADE_BANDS:
        if score <= limit:
            return letter
    return "F"


class Risk:
    def __init__(self) -> None:
        self.points: Dict[str, float] = {k: 0.0 for k in CATEGORY_CAP}
        self.raw: Dict[str, List[Dict]] = {k: [] for k in CATEGORY_CAP}

    def add(self, finding) -> None:
        cat = finding.category if finding.category in self.points else "web"
        self.raw[cat].append({"fid": finding.fid, "sev": finding.severity,
                              "weight": finding.weight})
        self.points[cat] += finding.weight

    def category_scores(self) -> Dict[str, Dict]:
        out = {}
        for cat, cap in CATEGORY_CAP.items():
            got = self.points.get(cat, 0.0)
            # Saturação suave: achar 20 coisas iguais não deve explodir a nota.
            scaled = cap * (1 - math.exp(-got / max(cap, 1)))
            out[cat] = {
                "raw_points": round(got, 1),
                "score": round(scaled, 1),
                "cap": cap,
                "findings": len(self.raw.get(cat, [])),
                "labels": sorted({r["fid"] for r in self.raw.get(cat, [])}),
            }
        return out

    def total(self, stats: Dict) -> int:
        cats = self.category_scores()
        weighted = sum(cats[c]["score"] for c in cats)
        extra = min(15.0, stats.get("open_ports_total", 0) * 0.4
                    + stats.get("panels_unprotected", 0) * 3.0
                    + stats.get("subdomains_live", 0) * 0.25)
        return max(0, min(100, int(round(weighted + extra))))


def evaluate(result: ScanResult) -> ScanResult:
    from .model import Finding

    risk = Risk()
    seen: set[tuple[str, str]] = set()

    def emit(fid: str, category: str, severity: str, title: str, target: str,
             evidence: str, action: str, ref: str = "") -> None:
        key = (fid, target.split(":")[0])
        if key in seen:
            return
        seen.add(key)
        weight = SEVERITY_WEIGHT[severity]
        finding = Finding(fid=fid, category=category, severity=severity, title=title,
                          target=target, evidence=evidence, action=action, ref=ref,
                          weight=weight)
        result.findings.append(finding)
        risk.add(finding)

    # ---------------- exposição de portas ---------------- #
    risky_open: Dict[int, List[str]] = {}
    for svc in result.services:
        if svc.port in RISKY_PORTS:
            risky_open.setdefault(svc.port, []).append(svc.host)
    for port, hosts in sorted(risky_open.items()):
        sev = "high" if port in (23, 21, 445, 3389, 6379, 27017, 2375, 8291) else "medium"
        name = PORTS.get(port, str(port))
        emit("porta.arriscada.aberta", "exposure", sev,
             f"{name.upper()} aberto em {len(hosts)} host(s)",
             ",".join(hosts[:4]),
             f"porta {port} ({name}) responde de fora",
             RISKY_PORTS[port], "rfc4251" if port == 22 else "")

    legacy = {23: "Telnet", 21: "FTP", 25: "SMTP sem TLS obrigatório"}
    for svc in result.services:
        if svc.port in (23, 21):
            emit("protocolo.legado", "protocol", "high" if svc.port == 23 else "medium",
                 f"{legacy[svc.port]} ainda exposto", svc.endpoint,
                 f"banner: {svc.banner[:70]}" if svc.banner else "porta aberta",
                 "Substituir por SSH/SFTP ou restringir por ACL.", "iso27001-A.8.20")

    # ---------------- TLS ---------------- #
    cert_hosts = [s for s in result.services if s.tls]
    for svc in result.services:
        cert = svc.tls
        if not cert:
            continue
        target = f"{svc.host}:{svc.port}"
        if cert.error and svc.port == 443:
            emit("tls.sem.certificado", "tls", "high", "TLS sem certificado utilizável",
                 target, cert.error or "handshake falhou",
                 "Publicar certificado válido; hoje o cliente vê aviso de segurança.")
        if cert.self_signed:
            emit("tls.autoassinado", "tls", "medium", "Certificado autoassinado",
                 target, f"subject == issuer == {cert.subject[:60]}",
                 "Trocar por certificado de CA pública ou aceitar o aviso conscientemente.",
                 "rfc5280")
        if cert.days_left is not None:
            if cert.days_left < 0:
                emit("tls.vencido", "tls", "critical", "Certificado vencido",
                     target, f"venceu há {-cert.days_left} dia(s) em {cert.not_after}",
                     "Renovar hoje: renovação automática ACME se possível.", "cabf-br-base")
            elif cert.days_left <= 15:
                emit("tls.vence_breve", "tls", "high", "Certificado vence em breve",
                     target, f"{cert.days_left} dia(s) restantes",
                     "Agendar renovação agora.", "cabf-br-base")
            elif cert.days_left <= 30:
                emit("tls.vence_30d", "tls", "medium", "Certificado vence em 30 dias",
                     target, f"{cert.days_left} dia(s) restantes",
                     "Garantir job de renovação no calendar.", "cabf-br-base")
        weak = [v for v in cert.tls_versions if v in ("TLSv1", "TLSv1.1")]
        if weak:
            emit("tls.versao.fraca", "tls", "medium",
                 "TLS antigo aceito: " + ", ".join(weak), target,
                 "servidor aceita handshake " + "/".join(cert.tls_versions),
                 "Desligar TLS 1.0/1.1 no listener HTTPS.")
        missing = [v for v in ("TLSv1.2", "TLSv1.3") if v not in cert.tls_versions]
        if svc.port == 443 and cert.tls_versions and missing == ["TLSv1.2", "TLSv1.3"]:
            emit("tls.sem.moderno", "tls", "high", "Nenhum TLS moderno disponível",
                 target, "aceita apenas " + "/".join(cert.tls_versions),
                 "Habilitar TLS 1.2+ (navegador atual exige).")
        if cert.san and svc.host not in cert.san and "*" not in "".join(cert.san):
            emit("tls.san.fora", "tls", "low", "Hostname fora do SAN",
                 target, f"SAN: {', '.join(cert.san[:4])}",
                 "Reemitir com o hostname no SAN.")

    # ---------------- HTTP / headers ---------------- #
    https_probes = [w for w in result.web_probes if w.status and w.scheme == "https"]
    primary = https_probes or [w for w in result.web_probes if w.status]
    for wp in primary:
        needed = {
            "strict-transport-security": ("hsts", "Medium", "Header HSTS ausente",
                                          "Ativar HSTS com max-age >= 15552000."),
            "content-security-policy": ("csp", "Low", "CSP ausente",
                                        "Definir CSP ao menos com default-src."),
            "x-content-type-options": ("nosniff", "Low", "X-Content-Type-Options ausente",
                                       "Adicionar `nosniff`."),
            "x-frame-options": ("xfo", "Low", "X-Frame-Options ausente",
                                "Bloquear framing ou usar CSP frame-ancestors."),
            "referrer-policy": ("refpolicy", "Low", "Referrer-Policy ausente",
                                "Definir `strict-origin-when-cross-origin`."),
        }
        for header, (short, _label, title, action) in needed.items():
            if header not in wp.security_headers:
                sev = {"strict-transport-security": "medium",
                       "content-security-policy": "low"}.get(header, "low")
                emit(f"header.{short}", "web", sev, title, wp.url,
                     "headers: " + (", ".join(sorted(wp.security_headers)) or "(nenhum)"),
                     action, "owasp-secure-headers")
        if wp.server and any(ch.isdigit() for ch in wp.server.split()[-1]):
            emit("banner.versao.http", "disclosure", "low", "Versão no header Server",
                 wp.url, f"Server: {wp.server}",
                 "Ocultar versão (server-tokens off / server_tokens off).")
        if wp.powered_by:
            emit("banner.powedbypage", "disclosure", "low", "X-Powered-By exposto",
                 wp.url, f"X-Powered-By: {wp.powered_by}", "Remover o header.")
        for name, flags in (wp.cookie_flags or {}).items():
            if flags and not flags.get("httponly"):
                emit("cookie.httponly", "web", "low", "Cookie sem HttpOnly", wp.url,
                     "Set-Cookie sem HttpOnly", "Marcar HttpOnly; SameSite=Lax.")
            if flags and not flags.get("secure"):
                emit("cookie.secure", "web", "low", "Cookie sem Secure", wp.url,
                     "Set-Cookie sem Secure", "Marcar Secure em todo cookie de sessão.")

    http_only = [w for w in result.web_probes if w.status and w.scheme == "http"]
    for wp in http_only:
        if wp.redirects and "https://" in wp.final_url:
            emit("http.redirect_ok", "web", "info", "HTTP redireciona para HTTPS",
                 wp.url, f"-> {wp.final_url}", "Manter como está.", "")
            break

    # ---------------- painéis ---------------- #
    for hit in result.panels:
        unprotected = hit.status == 200 and not hit.auth_wall
        if hit.family in ("divulgação",):
            emit("painel.divulgacao", "disclosure", "high" if hit.path != "/phpinfo.php" else "medium",
                 f"{hit.name} acessível", hit.url, f"HTTP {hit.status} — {hit.evidence}",
                 "Fechar ou proteger por auth.")
        elif hit.path == "/.git/config" or hit.path == "/.env":
            emit("painel.arquivo.interno", "disclosure", "critical" if hit.path == "/.env" else "high",
                 f"{hit.name} público", hit.url, f"HTTP {hit.status}",
                 "Servir 404 para arquivos de config do projeto.", "cwe538")
        elif unprotected:
            emit("painel.aberto", "exposure", "high", f"Painel {hit.name} sem porta de entrada",
                 hit.url, f"HTTP {hit.status} — {hit.evidence}",
                 "Colocar atrás de SSO/VPN ou exigir autenticação.")
        elif hit.auth_wall and hit.status in (401, 403):
            emit("painel.auth_ok", "exposure", "info", f"Painel {hit.name} protegido",
                 hit.url, f"HTTP {hit.status}", "Boa: pede credencial antes de entregar app.")

    # ---------------- vazamento de arquivo ---------------- #
    for sec in result.secrets:
        if sec.kind in ("env", "config"):
            emit("segredo.config_exposto", "disclosure", "high", f"{sec.path} legível",
                 f"{sec.host}{sec.path}", sec.evidence[:120],
                 "Bloquear no webserver; é onde mora a senha do banco.", "cwe538")
        elif sec.kind == "git":
            emit("segredo.git_exposto", "disclosure", "high", "Repositório Git navegável",
                 f"{sec.host}/.git/", "config do repositório público",
                 "Negar acesso a /.git na raiz.", "cwe540")
        elif sec.kind == "backup":
            emit("segredo.backup_exposto", "disclosure", "critical", "Dump de banco público",
                 f"{sec.host}{sec.path}", sec.evidence[:120],
                 "Mover backup para fora da webroot.")
        elif sec.kind == "info":
            emit("segredo.info_php", "disclosure", "medium", "phpinfo/info exposto",
                 f"{sec.host}{sec.path}", sec.evidence[:120],
                 "Remover de produção.")
        elif sec.kind == "spring":
            emit("segredo.actuator", "disclosure", "medium", "Actuator exposto",
                 f"{sec.host}{sec.path}", sec.evidence[:120],
                 "Expor apenas /health publicamente.")
        elif sec.kind == "security-txt":
            emit("segredo.security_txt", "web", "info", "security.txt presente",
                 f"{sec.host}/.well-known/security.txt", "achei o arquivo",
                 "Manter; revisar contato e expiry.", "rfc9116")

    # ---------------- versionamento em banner ---------------- #
    leakers = [s for s in result.services if s.version_leak]
    if leakers:
        emit("banner.versao.servico", "disclosure", "low", "Banner entrega versão de serviço",
             ",".join(s.endpoint for s in leakers[:4]),
             (leakers[0].banner.splitlines()[0][:80] if leakers[0].banner else ""),
             "Reduzir verbose nos serviços expostos.", "cwe200")

    # ---------------- DNS / sprawl ---------------- #
    live = [s for s in result.subdomains if s.ips]
    dead = [s for s in result.subdomains if not s.ips]
    orphan_ct = [s for s in dead if "ct" in s.source and "bruteforce" not in s.source]
    if orphan_ct:
        emit("dns.registro_orfao", "dns", "low",
             f"{len(orphan_ct)} nome(m) no CT sem resolver",
             ",".join(s.name for s in orphan_ct[:4]),
             "nomes do CT sem registro A na zona",
             "Limpar o que já foi embora; cada nome é uma superfície fantasma.", "cwe1035")
    if result.stats.get("wildcard"):
        emit("dns.wildcard", "dns", "medium", "Zona com registro coringa (*.domain)",
             result.target, "qualquer subdomínio resolve",
             "Wildcard esconde superfície: passar a enumerar por nome explícito.")
    huge = [s for s in live if len(s.ips) > 4]
    for s in huge[:3]:
        emit("dns.muitos_ips", "sprawl", "low", f"{s.name} resolve para {len(s.ips)} IP(s)",
             s.name, ", ".join(s.ips[:5]),
             "Checar balanceador e se todos os IPs estão atrás do mesmo WAF.")

    # ---------------- contexto ASN ---------------- #
    ctx = result.asn_context or {}
    if result.target_kind == "asn":
        sample = ctx.get("ptr_sample_size", 0) or len(ctx.get("ptr_sample", []))
        if sample and sample < 4:
            emit("asn.reverse.espora", "sprawl", "info", "Poucos reverse-DNS na amostra",
                 f"AS{ctx.get('asn')}", f"{sample} PTR respondidos",
                 "Amostra pequena: aumentar --samples para ter visão real.", "")
        hosts_from_ptr = ctx.get("domains_seen_in_ptr") or []
        if hosts_from_ptr:
            emit("asn.domingos.ptr", "sprawl", "info", "Domínios derivados de reverse-DNS",
                 f"AS{ctx.get('asn')}", ", ".join(hosts_from_ptr[:6]),
                 "Usar como pista de hosts órfãos de inventário.", "")

    result.category_scores = risk.category_scores()
    result.risk_score = risk.total(result.stats)
    result.grade = grade_for(result.risk_score)
    result.findings.sort(key=lambda f: (-SEVERITY_WEIGHT.get(f.severity, 0), f.category))
    return result
