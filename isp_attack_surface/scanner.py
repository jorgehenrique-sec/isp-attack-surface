"""Orquestração do scan."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional

from . import discovery, probe, scoring
from .catalog import PORTS
from .model import ScanResult, Service

# Portas que merecem HTTP em cima.
WEB_PORTS = {80, 443, 8080, 8443, 8000, 8008, 8888, 2052, 2082, 2083, 2095, 2096}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


PRIORITY_HINT = ("www", "mail", "webmail", "vpn", "radius", "billing", "api",
                 "speedtest", "portal", "lg", "noc", "monitor", "autodiscover",
                 "owa", "remote", "ssl", "clientarea", "cliente", "hosting",
                 "dashboard", "grafana", "zabbix", "gitlab", "mikrotik", "winbox",
                 "pbx", "sip", "voip", "tr069", "acs", "erp", "crm", "whmcs")


def _rank(sub, domain: str):
    label = sub.name.split(".")[0].lower()
    try:
        idx = PRIORITY_HINT.index(label)
    except ValueError:
        idx = len(PRIORITY_HINT)
    source_penalty = 1 if sub.source == "ct" else 0
    root_bonus = 0 if sub.name == domain else 1
    return (root_bonus, source_penalty + (0 if idx < 8 else 1), idx, -len(sub.ips))


def base_url_for(probe_obj) -> str:
    netloc = probe_obj.url.split("://", 1)[1]
    hostpart = netloc.split("/", 1)[0]
    scheme = probe_obj.url.split("://", 1)[0]
    return f"{scheme}://{hostpart}"


def scan_domain(domain: str, *, brute: bool = True, deep: int = 3,
                ports: Optional[Iterable[int]] = None, workers: int = 32,
                max_hosts: int = 12, panel_paths: bool = True,
                extra_words: Iterable[str] = (), timeout: float = 8.0,
                all_subdomains: bool = False) -> ScanResult:
    """Scan completo de um domínio."""
    domain = domain.lower().strip().rstrip(".")
    started = time.time()
    result = ScanResult(target=domain, target_kind="domain", started_at=_now())

    subs, stats = discovery.discover_subdomains(
        domain, brute=brute, extra_words=extra_words, deep=deep)
    live = [s for s in subs if s.ips]
    live.sort(key=lambda s: _rank(s, domain))
    hosts_to_probe = live[:max_hosts] if not all_subdomains else live
    result.subdomains = subs

    port_list = list(ports) if ports else sorted(PORTS)
    for sub in hosts_to_probe:
        ip = sub.ips[0] if sub.ips else None
        services = probe.scan_ports(sub.name, ip=ip, ports=port_list,
                                    workers=workers, timeout=2.5)
        for svc in services:
            if svc.port in (443, 8443, 9443, 2083, 2053, 2087, 636, 993, 995, 465):
                svc.tls = probe.check_tls(ip or sub.name, svc.port)
        result.services.extend(services)

    root_ip = next((s.ips[0] for s in subs if s.name == domain and s.ips), None)
    if root_ip is None and live:
        root_ip = live[0].ips[0]
    if root_ip:
        tls = probe.check_tls(root_ip, 443)
        if tls.subject or tls.error:
            already = any(s.host == domain and s.port == 443 for s in result.services)
            if not already:
                result.services.append(Service(host=domain, ip=root_ip, port=443,
                                               service="https", banner="", tls=tls))

    web_hosts: List[str] = []
    for sub in hosts_to_probe:
        has_web = any(s.host == sub.name and s.port in WEB_PORTS for s in result.services)
        label = sub.name.split(".")[0].lower()
        if sub.name == domain or has_web or label in ("www", "webmail", "mail", "portal",
                                                      "autodiscover", "owa", "dashboard"):
            web_hosts.append(sub.name)
    web_hosts = list(dict.fromkeys(web_hosts))[:max_hosts]

    for host in web_hosts:
        found = probe.probe_http(host, timeout=timeout)
        result.web_probes.extend(found)
        best = next((p for p in found if p.scheme == "https" and p.status), None) \
            or next((p for p in found if p.status), None)
        if not best:
            continue
        url = base_url_for(best)
        if panel_paths:
            result.panels.extend(probe.find_panels(host, url, timeout=timeout))
        result.secrets.extend(probe.find_secrets(host, url, timeout=timeout))

    stats["live_subdomains"] = len(live)
    stats["dead_subdomains"] = len([s for s in subs if not s.ips])
    stats["hosts_probed"] = [s.name for s in hosts_to_probe]
    stats["open_ports_total"] = len(result.services)
    stats["panels_unprotected"] = len([p for p in result.panels
                                       if p.status == 200 and not p.auth_wall])
    stats["web_hosts"] = web_hosts
    result.stats = stats

    scoring.evaluate(result)
    result.finished_at = _now()
    result.duration_s = time.time() - started
    return result


def scan_asn(asn: str, *, sample_prefixes: int = 3, sample_per_prefix: int = 10,
             domains: Optional[List[str]] = None, brute: bool = True,
             deep: int = 3, max_hosts: int = 8, workers: int = 32,
             all_subdomains: bool = False, timeout: float = 8.0) -> ScanResult:
    """Contexto de ASN + scan dos domínios derivados do reverse-DNS."""
    started = time.time()
    ctx = discovery.asn_context(asn, sample_prefixes=sample_prefixes,
                                sample_per_prefix=sample_per_prefix)
    number = ctx.get("asn") or "".join(c for c in str(asn) if c.isdigit())
    result = ScanResult(target=f"AS{number}", target_kind="asn",
                        started_at=_now(), asn_context=ctx)

    targets = [d for d in (domains or (ctx.get("domains_seen_in_ptr") or [])) if "." in d]
    targets = list(dict.fromkeys(targets))[:3]
    merged_stats: Dict[str, object] = {}
    per_target = {}
    if not targets:
        merged_stats["aviso"] = "ASN sem reverse-DNS na amostra; rode com --domain também."
    for target in targets:
        single = scan_domain(target, brute=brute, deep=deep, workers=workers,
                             max_hosts=max_hosts, all_subdomains=all_subdomains,
                             timeout=timeout)
        result.subdomains.extend(single.subdomains)
        result.services.extend(single.services)
        result.web_probes.extend(single.web_probes)
        result.panels.extend(single.panels)
        result.secrets.extend(single.secrets)
        per_target[target] = {"risk_score": single.risk_score, "grade": single.grade,
                              "subdominios_vivos": single.stats.get("live_subdomains", 0),
                              "portas_abertas": single.stats.get("open_ports_total", 0)}
    live = [s for s in result.subdomains if s.ips]
    merged_stats.update({
        "por_dominio": per_target,
        "dominios_analisados": targets,
        "live_subdomains": len(live),
        "dead_subdomains": len([s for s in result.subdomains if not s.ips]),
        "open_ports_total": len(result.services),
        "panels_unprotected": len([p for p in result.panels
                                   if p.status == 200 and not p.auth_wall]),
    })
    result.stats = merged_stats
    scoring.evaluate(result)
    result.finished_at = _now()
    result.duration_s = time.time() - started
    return result
