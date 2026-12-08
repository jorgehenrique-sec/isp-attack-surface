"""Modelos de dados compartilhados pelo scanner."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass
class Finding:
    """Um achado concreto, sempre com evidência e recomendação."""

    fid: str
    category: str            # exposure | protocol | tls | web | dns | sprawl | disclosure
    severity: str            # ver SEVERITIES
    title: str
    target: str              # host, ip:porta, dominio...
    evidence: str
    action: str
    ref: str = ""
    weight: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CertInfo:
    host: str
    subject: str = ""
    issuer: str = ""
    san: List[str] = field(default_factory=list)
    not_before: str = ""
    not_after: str = ""
    days_left: Optional[int] = None
    self_signed: bool = False
    tls_versions: List[str] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Service:
    host: str
    ip: str
    port: int
    open: bool = True
    service: str = ""
    product: str = ""
    banner: str = ""
    tls: Optional[CertInfo] = None
    version_leak: bool = False

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["tls"] = self.tls.to_dict() if self.tls else None
        return d

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class WebProbe:
    host: str
    scheme: str = "https"
    url: str = ""
    status: Optional[int] = None
    final_url: str = ""
    title: str = ""
    server: str = ""
    powered_by: str = ""
    tech: List[str] = field(default_factory=list)
    security_headers: Dict[str, str] = field(default_factory=dict)
    cookie_flags: Dict[str, Dict[str, bool]] = field(default_factory=dict)
    body_len: int = 0
    body_snippet: str = ""
    error: str = ""
    redirects: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PanelHit:
    host: str
    path: str
    url: str
    status: int
    name: str
    family: str              # painel | monitoramento | banco | devops |billing| suporte | outro
    auth_wall: bool          # 401/403/login => tem porta de entrada
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SecretHit:
    host: str
    path: str
    status: int
    kind: str                # env | git | backup | info | openapi | metrics
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SubdomainInfo:
    name: str
    source: str              # ct | passive-dns | bruteforce | ptr
    ips: List[str] = field(default_factory=list)
    wildcard: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    target_kind: str         # domain | asn
    started_at: str = ""
    finished_at: str = ""
    duration_s: float = 0.0
    subdomains: List[SubdomainInfo] = field(default_factory=list)
    services: List[Service] = field(default_factory=list)
    web_probes: List[WebProbe] = field(default_factory=list)
    panels: List[PanelHit] = field(default_factory=list)
    secrets: List[SecretHit] = field(default_factory=list)
    asn_context: Dict[str, Any] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "?"
    category_scores: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    stats: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "target_kind": self.target_kind,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": round(self.duration_s, 2),
            "risk_score": self.risk_score,
            "grade": self.grade,
            "category_scores": self.category_scores,
            "stats": self.stats,
            "asn_context": self.asn_context,
            "subdomains": [s.to_dict() for s in self.subdomains],
            "services": [s.to_dict() for s in self.services],
            "web_probes": [w.to_dict() for w in self.web_probes],
            "panels": [p.to_dict() for p in self.panels],
            "secrets": [s.to_dict() for s in self.secrets],
            "findings": [f.to_dict() for f in self.findings],
        }