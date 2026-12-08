"""Descoberta: subdomínios (CT + passivo + força bruta) e contexto de ASN."""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterable, List, Set, Tuple

from . import net
from .catalog import CT_SOURCES, isp_words
from .model import SubdomainInfo

USER_AGENT = net.USER_AGENT


def _get_json(url: str, timeout: float = 20.0):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def ct_subdomains(domain: str, timeout: float = 20.0) -> Tuple[List[str], List[str]]:
    """Certificate Transparency. Retorna (nomes, fontes_usadas)."""
    names: List[str] = []
    sources: List[str] = []
    for template in CT_SOURCES:
        url = template.format(domain=domain, domain_enc=urllib.parse.quote(domain))
        try:
            data = _get_json(url, timeout)
        except Exception:
            continue
        sources.append(urllib.parse.urlsplit(url).hostname or url)
        if "crt.sh" in url:
            rows = data if isinstance(data, list) else data.get("certificates", [])
            for row in rows or []:
                for field in ("name_value", "common_name"):
                    for value in str(row.get(field, "")).splitlines():
                        names.append(value.strip().lower().rstrip("."))
        else:
            for entry in data if isinstance(data, list) else []:
                for value in entry.get("dns_names", []) or []:
                    names.append(str(value).strip().lower().rstrip("."))
    return names, sources


def passive_dns(domain: str) -> List[Tuple[str, str]]:
    """AlienVault OTX. Pode responder 403 — é opcional."""
    url = (f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}"
           "/passive_dns")
    try:
        data = _get_json(url, timeout=12.0)
    except Exception:
        return []
    out = []
    for rec in data.get("passive_dns", []) or []:
        hostname = (rec.get("hostname") or "").strip().lower().rstrip(".")
        address = rec.get("address") or ""
        if hostname:
            out.append((hostname, address))
    return out


def bruteforce_candidates(domain: str, root_labels: int = 3,
                          extra: Iterable[str] = ()) -> List[str]:
    words = set(isp_words()) | {w.strip().lower() for w in extra if w.strip()}
    labels = domain.lower().split(".")
    bases = [".".join(labels[i:]) for i in range(min(root_labels, len(labels)))]
    candidates = set()
    for base in bases:
        for word in words:
            candidate = f"{word}.{base}"
            if candidate != domain and "*" not in candidate:
                candidates.add(candidate)
    return sorted(candidates)


def detect_wildcard(domain: str) -> bool:
    probe = f"wcardprobe-{abs(hash(domain)) % 10**6}.{domain}"
    return bool(net.resolve(probe, "A"))


def filter_under(name: str, domain: str) -> bool:
    name = name.lower().rstrip(".")
    return name == domain or name.endswith("." + domain)


def discover_subdomains(domain: str, max_workers: int = 40, brute: bool = True,
                       use_ct: bool = True, use_passive: bool = True,
                       extra_words: Iterable[str] = (), deep: int = 3) -> Tuple[List[SubdomainInfo], Dict[str, object]]:
    names: Set[str] = set()
    source_of: Dict[str, Set[str]] = {}
    stats: Dict[str, object] = {"ct_sources": [], "passive_records": 0,
                                "candidates_tested": 0, "wildcard": False}

    def add(name: str, source: str) -> None:
        name = name.lower().rstrip(".")
        if not name or "." not in name or name.startswith("*") or not filter_under(name, domain):
            return
        names.add(name)
        source_of.setdefault(name, set()).add(source)

    add(domain, "seed")

    if use_ct:
        ct_names, ct_sources = ct_subdomains(domain)
        stats["ct_sources"] = ct_sources
        for name in ct_names:
            add(name, "ct")

    if use_passive:
        records = passive_dns(domain)
        stats["passive_records"] = len(records)
        for name, _ip in records:
            add(name, "passive-dns")

    wildcard = detect_wildcard(domain)
    stats["wildcard"] = wildcard

    if brute:
        candidates = [c for c in bruteforce_candidates(domain, extra=extra_words)]
        stats["candidates_tested"] = len(candidates)
        resolved = net.resolve_all(candidates, workers=max_workers)
        for name, ips in resolved.items():
            if ips:
                add(name, "bruteforce")

    ptr_names: Dict[str, str] = {}
    infos: List[SubdomainInfo] = []
    all_ips = net.resolve_all(names, workers=max_workers)
    for name in sorted(names):
        ips = all_ips.get(name, [])
        info = SubdomainInfo(name=name, source="+".join(sorted(source_of.get(name, {"?"}))),
                             ips=ips, wildcard=wildcard)
        infos.append(info)
        if ips and not ptr_names:
            pass
    return infos, stats


def asn_context(asn: str, sample_prefixes: int = 2, sample_per_prefix: int = 8) -> Dict[str, object]:
    """Dados do ASN via RDAP e amostra de reverse-DNS nos prefixes anunciados."""
    number = "".join(ch for ch in str(asn).upper() if ch.isdigit())
    ctx: Dict[str, object] = {"asn": number or asn}
    rdap_urls = [f"https://rdap.org/autnum/{number}",
                 f"https://rdap.db.ripe.net/autnum/{number}",
                 f"https://rdap.registro.br/autnum/{number}"]
    prefixes: List[str] = []
    org = ""
    country = ""
    for url in rdap_urls:
        try:
            data = _get_json(url, timeout=15.0)
        except Exception:
            continue
        ctx["rdap_source"] = url
        ctx.setdefault("handles", []).append(data.get("handle"))
        for entity in data.get("entities", []) or []:
            vcard = (entity.get("vcardArray") or [None, []])[1]
            fn = next((item[3] for item in vcard if item[0] == "fn"), "")
            if fn and not org:
                org = str(fn)
            cc = next((item[3] for item in vcard if item[0] == "cc"), "")
            if cc and not country:
                country = str(cc)
        links = data.get("entities", []) or []
        for link in data.get("links", []) or []:
            href = link.get("href", "")
            if "/ip/" in href and href not in prefixes:
                prefixes.append(href.rsplit("/ip/", 1)[1])
        if org and prefixes:
            break
    ctx["org"] = org
    ctx["country"] = country
    # IPs announced via RIPEstat só quando o RDAP não deu prefixo.
    if not prefixes:
        try:
            stat = _get_json(
                f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{number}",
                timeout=20.0)
            for item in stat.get("data", {}).get("prefixes", []) or []:
                prefixes.append(item.get("prefix"))
        except Exception:
            pass
    prefixes = [p for p in prefixes if p][:sample_prefixes * 2]
    ctx["prefixes_seen"] = prefixes
    ctx["prefix_count"] = len(prefixes)

    ptr_results: List[Tuple[str, str]] = []
    if prefixes:
        addresses = _addresses_from_prefixes(prefixes[:sample_prefixes], sample_per_prefix)
        with ThreadPoolExecutor(max_workers=24) as pool:
            results = list(pool.map(lambda a: (a, net.ptr(a)), addresses))
        ptr_results = [(a, n) for a, n in results if n]
    ctx["ptr_sample"] = [{"ip": a, "ptr": n} for a, n in ptr_results]
    ctx["ptr_sample_size"] = sum(len(p.split("/")[1:2] and [p]) for p in []) or len(ptr_results)
    domains_in_ptr = sorted({n.split(".", 1)[1] if "." in n else n for _, n in ptr_results})
    ctx["domains_seen_in_ptr"] = domains_in_ptr[:20]
    return ctx


def _addresses_from_prefixes(prefixes: List[str], per_prefix: int) -> List[str]:
    import ipaddress

    out: List[str] = []
    for prefix in prefixes:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            continue
        step = max(1, network.num_addresses // max(1, per_prefix))
        picked = []
        offset = min(step, 3) if network.num_addresses > 8 else 1
        for i in range(offset, min(network.num_addresses, 64_000), step):
            addr = network.network_address + i
            if addr.version == 6 and i > 8:
                break
            picked.append(str(addr))
            if len(picked) >= per_prefix:
                break
        out.extend(picked)
    return out
