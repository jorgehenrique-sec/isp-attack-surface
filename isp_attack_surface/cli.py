"""Linha de comando: isp-surface."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, report as report_mod
from .catalog import PORTS
from .scanner import scan_asn, scan_domain

ASN_RE = re.compile(r"^(?:as)?(\d{1,10})$", re.I)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="isp-surface",
        description="Mapeia a superfície de ataque de um domínio ou ASN de ISP "
                    "e gera relatório com nota de risco.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""exemplos:
  isp-surface algar.com.br
  isp-surface --asn AS28573 --samples 12
  isp-surface exemplo.com.br --no-brute --max-hosts 5 --json out.json -o report.md
  isp-surface exemplo.com.br --baseline scan-antigo.json
""")
    p.add_argument("target", nargs="?", help="domínio (ex.: provedor.com.br)")
    p.add_argument("--asn", help="ASN do provedor (ex.: AS28573 ou 28573)")
    p.add_argument("--domain", action="append", default=[],
                   help="domínio extra para o modo ASN (repetível)")
    p.add_argument("-o", "--output", help="escreve Markdown neste arquivo")
    p.add_argument("--json", dest="json_out", metavar="ARQ",
                   help="escreve JSON completo (serve de baseline depois)")
    p.add_argument("--baseline", help="JSON anterior: mostra o que entrou e o que saiu")
    p.add_argument("--no-brute", action="store_true", help="pula enumeração por wordlist")
    p.add_argument("--no-ct", action="store_true", help="não consulta Certificate Transparency")
    p.add_argument("--max-hosts", type=int, default=12,
                   help="quantos hosts sonda fundo (padrão 12)")
    p.add_argument("--ports", help="portas personalizadas, ex.: 22,80,443,8291")
    p.add_argument("--all-subdomains", action="store_true",
                   help="sonda todos os subdomínios vivos (lento)")
    p.add_argument("--samples", type=int, default=10,
                   help=" IPs por prefixo no modo ASN (padrão 10)")
    p.add_argument("--prefixes", type=int, default=3,
                   help="prefixos amostrados no modo ASN (padrão 3)")
    p.add_argument("--workers", type=int, default=32, help="concorrência (padrão 32)")
    p.add_argument("--timeout", type=float, default=8.0, help="timeout HTTP (padrão 8)")
    p.add_argument("--word", action="append", default=[],
                   help="palavra extra na wordlist (repetível)")
    p.add_argument("--fail-under", type=int, metavar="NOTA",
                   help="saída 1 se a nota for pior que essa (CI)")
    p.add_argument("--json-only", action="store_true", help="só imprime o JSON")
    p.add_argument("--quiet", action="store_true", help="sem resumo no terminal")
    p.add_argument("--authorized", action="store_true",
                   help="obrigatório: confirma que você é dono do alvo ou tem "
                        "autorização expressa para auditá-lo")
    p.add_argument("-V", "--version", action="version", version=f"isp-surface {__version__}")
    return p


def _load_baseline(path: str):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[aviso] baseline ilegível: {exc}", file=sys.stderr)
        return None
    from .model import ScanResult
    res = ScanResult(target=data.get("target", "?"),
                     target_kind=data.get("target_kind", "domain"),
                     started_at=data.get("started_at", ""),
                     finished_at=data.get("finished_at", ""))
    res.risk_score = data.get("risk_score", 0)
    res.grade = data.get("grade", "?")
    from .model import Finding
    for f in data.get("findings", []):
        res.findings.append(Finding(**{k: v for k, v in f.items()
                                       if k in Finding.__dataclass_fields__}))
    return res


MAX_WORKERS = 32
MAX_HOSTS = 50


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    # Salvaguardas de uso responsável: a ferramenta é defensiva e só roda
    # com confirmação explícita de autorização sobre o alvo.
    if not args.authorized:
        print("Uso responsável: esta ferramenta audita a superfície de ataque "
              "de um alvo. Rode apenas em ativos próprios ou com autorização "
              "expressa do proprietário e confirme com --authorized.",
              file=sys.stderr)
        return 2
    if args.workers > MAX_WORKERS:
        print(f"[aviso] concorrência limitada a {MAX_WORKERS} para não "
              "sobrecarregar o alvo.", file=sys.stderr)
        args.workers = MAX_WORKERS
    if args.max_hosts > MAX_HOSTS and not args.all_subdomains:
        print(f"[aviso] hosts sondados limitados a {MAX_HOSTS}.",
              file=sys.stderr)
        args.max_hosts = MAX_HOSTS
    ports = None
    if args.ports:
        ports = [int(x) for x in re.split(r"[,\s]+", args.ports.strip()) if x.strip()]

    result = None
    asn_match = args.asn and ASN_RE.match(args.asn.strip())
    if asn_match:
        result = scan_asn(asn_match.group(1), domains=args.domain or None,
                          sample_prefixes=args.prefixes, sample_per_prefix=args.samples,
                          brute=not args.no_brute, max_hosts=args.max_hosts,
                          workers=args.workers, all_subdomains=args.all_subdomains,
                          timeout=args.timeout)
    elif args.target:
        domain = args.target.strip().lower()
        if domain.startswith(("http://", "https://")):
            domain = re.sub(r"^https?://", "", domain).split("/")[0]
        result = scan_domain(domain, brute=not args.no_brute, workers=args.workers,
                             max_hosts=args.max_hosts, ports=ports,
                             all_subdomains=args.all_subdomains,
                             extra_words=args.word, timeout=args.timeout)
    else:
        print("informe um domínio ou --asn ASxxxxx", file=sys.stderr)
        return 2

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    markdown = report_mod.to_markdown(result)
    if args.baseline:
        old = _load_baseline(args.baseline)
        if old:
            markdown += "\n" + report_mod.diff_markdown(old, result)
    if args.output:
        Path(args.output).write_text(markdown, encoding="utf-8")

    if args.json_only:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        if not args.quiet:
            print(report_mod.console_summary(result))
        if args.output:
            print(f"\nrelatório salvo em {args.output}")

    if args.fail_under is not None and result.risk_score > args.fail_under:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
