# isp-attack-surface

Mapeia a superfície de ataque de um domínio ou ASN de provedor de internet (ISP) e gera relatório com nota de risco.

## O que faz
- Descoberta de subdomínios (Certificate Transparency + wordlist).
- Sondagem de serviços e painéis de gerência expostos.
- Avaliação de TLS/certificados e headers de segurança.
- Nota de risco por ativo e relatório em Markdown/JSON, com comparação por baseline.

## Uso
```bash
python3 -m isp_attack_surface.cli provedor.com.br --authorized -o relatorio.md
python3 -m isp_attack_surface.cli --asn AS00000 --authorized --json resultado.json
```

## Aviso
Use apenas em ativos próprios ou com autorização expressa do proprietário. Ferramenta defensiva, feita para auditoria e hardening de provedores.

## Autor
Jorge Henrique Moreira e Silva — Pentester & AppSec, segurança para ISPs.
LinkedIn: https://www.linkedin.com/in/jorge-henrique-moreira-e-silva
