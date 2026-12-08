"""Saída: Markdown legível, JSON para diff, e tabela no terminal."""

from __future__ import annotations

from collections import Counter
from typing import Dict, List

from .catalog import PORTS, RISKY_PORTS
from .model import ScanResult

SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
CATEGORY_LABEL = {
    "exposure": "Exposição de serviços",
    "protocol": "Protocolos legados",
    "tls": "TLS e certificados",
    "web": "Endurecimento HTTP",
    "disclosure": "Vazamento de informação",
    "sprawl": "Sprawl de inventário",
    "dns": "DNS",
}
GRADE_NOTE = {
    "A": "Superfície enxuta; nada gritando.",
    "B": "Razoável; corrigir os achados altos.",
    "C": "Vários pontos fáceis de fechar.",
    "D": "Muita coisa exposta sem necessidade.",
    "F": "Aberto demais para produção.",
}


def _table(headers: List[str], rows: List[List[str]]) -> str:
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(c).replace("|", "/") for c in row) + " |")
    return "\n".join(out)


def summary_lines(result: ScanResult) -> List[str]:
    sev = Counter(f.severity for f in result.findings if f.severity != "info")
    parts = []
    for key in ("critical", "high", "medium", "low"):
        if sev.get(key):
            parts.append(f"{sev[key]} {key}")
    stats = result.stats or {}
    parts.append(f"{stats.get('live_subdomains', 0)} subdomínios vivos")
    parts.append(f"{stats.get('open_ports_total', 0)} portas abertas")
    parts.append(f"{len(result.panels)} painéis encontrados")
    return [" · ".join(parts)]


def console_summary(result: ScanResult, width: int = 78) -> str:
    bar_len = 26
    filled = int(round(bar_len * (100 - result.risk_score) / 100))
    bar = "█" * filled + "░" * (bar_len - filled)
    lines = [
        "=" * width,
        f" {result.target}  ({result.target_kind})",
        f" risco {result.risk_score}/100   nota {result.grade}   {GRADE_NOTE.get(result.grade, '')}",
        f" [{bar}]",
        "-" * width,
    ]
    for cat, data in sorted((result.category_scores or {}).items(),
                            key=lambda kv: -kv[1]["score"]):
        if not data["findings"]:
            continue
        label = CATEGORY_LABEL.get(cat, cat)
        lines.append(f"  {label:<28} {data['score']:>5.1f}/{data['cap']:<3} "
                     f"({data['findings']} achado{'s' if data['findings'] > 1 else ''})")
    lines.append("-" * width)
    crit_high = [f for f in result.findings if f.severity in ("critical", "high")]
    for f in crit_high[:12]:
        lines.append(f"  {SEV_ICON[f.severity]} {f.title} — {f.target}")
    if len(crit_high) > 12:
        lines.append(f"  … e mais {len(crit_high) - 12}")
    lines.append("=" * width)
    return "\n".join(lines)


def to_markdown(result: ScanResult) -> str:
    stats = result.stats or {}
    md: List[str] = []
    md.append(f"# Superfície de ataque — {result.target}")
    md.append("")
    md.append(f"- **Tipo de alvo:** {result.target_kind}")
    if result.asn_context:
        ctx = result.asn_context
        md.append(f"- **ASN:** AS{ctx.get('asn')} — {ctx.get('org') or 'sem nome no RDAP'}"
                  + (f" ({ctx.get('country')})" if ctx.get('country') else ""))
        md.append(f"- **Prefixos anunciados vistos:** {ctx.get('prefix_count', 0)}"
                  + (f" (ex.: {', '.join(ctx.get('prefixes_seen', [])[:4])}"
                     f"{', …' if ctx.get('prefix_count', 0) > 4 else ''})"
                     if ctx.get("prefixes_seen") else ""))
        ptr = ctx.get("ptr_sample") or []
        if ptr:
            md.append(f"- **Reverse-DNS na amostra:** "
                      + ", ".join(f"`{r['ip']} → {r['ptr']}`" for r in ptr[:6]))
    md.append(f"- **Execução:** {result.started_at} → {result.finished_at} "
              f"({round(result.duration_s, 1)} s)")
    md.append(f"- **Cobertura:** {stats.get('live_subdomains', 0)} subdomínios vivos, "
              f"{stats.get('dead_subdomains', 0)} sem registro, "
              f"{stats.get('open_ports_total', 0)} portas abertas, "
              f"{len(result.panels)} painéis, {len(result.secrets)} arquivos sensíveis")
    md.append("")
    md.append("## Nota de risco")
    md.append("")
    md.append(f"**{result.risk_score}/100** — nota **{result.grade}**. {GRADE_NOTE.get(result.grade, '')}")
    md.append("")
    rows = [[CATEGORY_LABEL.get(k, k), f"{v['score']} / {v['cap']}", v['findings'],
             ", ".join(v["labels"][:4]) or "—"]
            for k, v in sorted((result.category_scores or {}).items(),
                               key=lambda kv: -kv[1]["score"])]
    md.append(_table(["Categoria", "Risco acumulado", "Achados", "Regras disparadas"], rows))
    md.append("")

    crit = [f for f in result.findings if f.severity in ("critical", "high")]
    if crit:
        md.append("## O que dói primeiro")
        md.append("")
        for f in crit:
            md.append(f"### {SEV_ICON[f.severity]} {f.title}")
            md.append(f"- **Onde:** `{f.target}`")
            md.append(f"- **Evidência:** {f.evidence}")
            md.append(f"- **Ação:** {f.action}" + (f" *(ref. {f.ref})*" if f.ref else ""))
            md.append("")

    md.append("## Serviços expostos")
    md.append("")
    if result.services:
        by_host: Dict[str, List[str]] = {}
        for svc in sorted(result.services, key=lambda s: (s.host, s.port)):
            note = ""
            if svc.port in RISKY_PORTS:
                note = " ⚠️ " + RISKY_PORTS[svc.port][:60]
            elif svc.tls and svc.tls.days_left is not None and svc.tls.days_left <= 30:
                note = f" ⏳ cert em {svc.tls.days_left}d"
            product = svc.product or svc.service
            leak = " *" if svc.version_leak else ""
            banner = f" — `{svc.banner.splitlines()[0][:50]}`" if svc.banner and note else ""
            by_host.setdefault(svc.host, []).append(
                f"**{svc.port}**/{svc.service} — {product}{leak}{note}{banner}")
        for host, items in by_host.items():
            md.append(f"- **{host}**")
            md.extend(f"  - {i}" for i in items)
    else:
        md.append("_Nenhuma porta do catálogo respondeu._")
    md.append("")

    md.append("## Painéis de gerência")
    md.append("")
    if result.panels:
        rows = [[p.name, p.family, f"[{p.url}]({p.url})", str(p.status),
                 "protegido" if p.auth_wall else ("**aberto**" if p.status == 200 else "?"),
                 p.evidence[:60]]
                for p in sorted(result.panels, key=lambda p: (not p.auth_wall, p.path))]
        md.append(_table(["Painel", "Família", "URL", "Status", "Autenticação", "Título"], rows))
    else:
        md.append("_Nenhum painel conhecido encontrado._")
    md.append("")

    certs = [s for s in result.services if s.tls and (s.tls.subject or s.tls.error)]
    if certs:
        md.append("## Certificados")
        md.append("")
        rows = []
        for svc in certs:
            tls = svc.tls
            rows.append([f"{svc.host}:{svc.port}", tls.subject or tls.error or "—",
                         tls.issuer or "—",
                         f"{tls.days_left} d" if tls.days_left is not None else "—",
                         ", ".join(tls.tls_versions) or "—",
                         "autoassinado" if tls.self_signed else ""])
        md.append(_table(["Endpoint", "Subject", "Emissor", "Validade", "TLS aceito", "Obs."], rows))
        md.append("")

    if result.subdomains:
        md.append("## Subdomínios encontrados")
        md.append("")
        live_rows = [[s.name, ",".join(s.ips[:3]), s.source]
                     for s in sorted(result.subdomains, key=lambda s: s.name) if s.ips]
        dead = [s.name for s in result.subdomains if not s.ips]
        md.append(_table(["Nome", "IPs", "Fonte"], live_rows))
        if dead:
            md.append("")
            md.append(f"Sem registro (superfície fantasma no CT/brute): {', '.join('`%s`' % d for d in dead[:20])}"
                      + ("…" if len(dead) > 20 else ""))
        md.append("")

    rest = [f for f in result.findings if f.severity in ("medium", "low")]
    if rest:
        md.append("## Restante da lista")
        md.append("")
        md.append(_table(["Sev.", "Achado", "Alvo", "Ação"],
                         [[SEV_ICON[f.severity], f.title, f"`{f.target}`", f.action]
                          for f in rest]))
        md.append("")

    md.append("## Metodologia")
    md.append("")
    md.append("- Subdomínios: Certificate Transparency (crt.sh + Cert Spotter), DNS passivo, "
              "e força bruta com wordlist do nicho ISP.")
    md.append("- Portas: catálogo fixo de ~70 portas com connect-TCP e grab de banner.")
    md.append("- TLS: certificado real via handshake, versões negociadas de baixo pra cima.")
    md.append("- Risco: peso por severidade, teto por categoria e saturação suave "
              "(achar muito da mesma coisa não dobra a nota).")
    md.append("")
    return "\n".join(md)


def diff_markdown(old: ScanResult, new: ScanResult) -> str:
    old_ids = {f.fid + "|" + f.target for f in old.findings}
    new_ids = {f.fid + "|" + f.target for f in new.findings}
    added = [f for f in new.findings if f.fid + "|" + f.target not in old_ids]
    removed = [f for f in old.findings if f.fid + "|" + f.target not in new_ids]
    lines = ["## Comparativo com a execução anterior", "",
             f"- Nota: {old.risk_score} ({old.grade}) → {new.risk_score} ({new.grade})"]
    for f in added[:15]:
        lines.append(f"- 🔴 entrou: {f.title} (`{f.target}`)")
    for f in removed[:15]:
        lines.append(f"- 🟢 saiu: {f.title} (`{f.target}`)")
    return "\n".join(lines) + ("\n" if len(added) + len(removed) > 0 else "")
