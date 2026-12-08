"""Camada de rede: DNS (com DoH), HTTP, TCP/banner e TLS.

Tudo em biblioteca padrão, para que a ferramenta rode numa VPS de cliente
sem `pip install` de coisa pesada.
"""

from __future__ import annotations

import gzip
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterable, List, Optional, Tuple

USER_AGENT = "isp-attack-surface (+https://github.com/jorgehenrique-sec/isp-attack-surface)"
DOH_RESOLVERS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)
_doh_cache: Dict[Tuple[str, str], List[str]] = {}
_ptr_cache: Dict[str, str] = {}


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #
def _doh_query(name: str, rtype: str, timeout: float = 6.0) -> List[str]:
    """Resolve via DNS-over-HTTPS. Usado quando o resolver local falha."""
    q = f"{rtype}-JSON"
    for endpoint in DOH_RESOLVERS:
        url = f"{endpoint}?name={urllib.parse.quote(name)}&type={q}"
        req = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT, "Accept": "application/dns-json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except Exception:
            continue
        out: List[str] = []
        for rec in payload.get("Answer", []) or []:
            data = rec.get("data", "")
            if rtype == "CNAME":
                out.append(data.rstrip("."))
            elif rtype == "TXT":
                out.append(data.strip('"'))
            else:
                out.append(data)
        if out:
            return out
    return []


def resolve(name: str, rtype: str = "A", timeout: float = 4.0) -> List[str]:
    key = (name.lower().rstrip("."), rtype.upper())
    if key in _doh_cache:
        return _doh_cache[key]
    result: List[str] = []
    try:
        infos = socket.getaddrinfo(name, None)
        if rtype.upper() == "A":
            result = sorted({i[4][0] for i in infos if ":" not in i[4][0]})
        elif rtype.upper() == "AAAA":
            result = sorted({i[4][0] for i in infos if ":" in i[4][0]})
    except (socket.gaierror, UnicodeError, OSError):
        pass
    if not result:
        result = _doh_query(key[0], key[1], timeout)
    if len(result) > 1:
        # CNAMEs podem vir junto: mantém só o último salto útil.
        result = [r for r in result if not r.replace(".", "").isdigit()] or result
    _doh_cache[key] = result
    return result


def has_a(name: str, timeout: float = 4.0) -> bool:
    return bool(resolve(name, "A", timeout) or resolve(name, "CNAME", timeout))


def ptr(ip: str, timeout: float = 4.0) -> str:
    if ip in _ptr_cache:
        return _ptr_cache[ip]
    name = ""
    try:
        name = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
    except (socket.herror, OSError, UnicodeError):
        pass
    if not name:
        found = _doh_query(ip, "PTR", timeout)
        name = found[0].lower().rstrip(".") if found else ""
    _ptr_cache[ip] = name
    return name


def resolve_all(names: Iterable[str], workers: int = 40, timeout: float = 4.0) -> Dict[str, List[str]]:
    names = sorted(set(n.lower().rstrip(".") for n in names if n))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return {n: resolve(n, "A", timeout) for n in names}


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class HttpResponse:
    def __init__(self, status, headers, body, url, elapsed, error=""):
        self.status = status
        self.headers: Dict[str, str] = {k.lower(): v for k, v in (headers or {}).items()}
        self.body = body or b""
        self.url = url
        self.elapsed = elapsed
        self.error = error

    @property
    def text(self) -> str:
        raw = self.body
        enc = self.headers.get("content-encoding", "")
        try:
            if "gzip" in enc:
                raw = gzip.decompress(raw)
            elif "deflate" in enc:
                raw = zlib.decompress(raw)
        except Exception:
            pass
        ctype = self.headers.get("content-type", "")
        charset = "utf-8"
        if "charset=" in ctype:
            charset = ctype.split("charset=", 1)[1].split(";")[0].strip() or "utf-8"
        try:
            return raw.decode(charset, errors="replace")
        except LookupError:
            return raw.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return bool(self.status and 200 <= self.status < 400)


def fetch(url: str, timeout: float = 8.0, max_body: int = 120_000,
          allow_insecure: bool = True, max_redirects: int = 4) -> HttpResponse:
    """GET simples com redirecionamentos manuais (mantém http->https explícito)."""
    import time

    seen: List[str] = []
    current = url
    started = time.time()
    error = ""
    for _ in range(max_redirects + 1):
        if current in seen:
            break
        seen.append(current)
        req = urllib.request.Request(
            current,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*",
                     "Accept-Encoding": "gzip, deflate"},
            method="GET",
        )
        ctx = _ssl_context(insecure=allow_insecure)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                body = resp.read(max_body)
                headers = dict(resp.headers.items())
                status = resp.status
                final = resp.geturl()
        except urllib.error.HTTPError as exc:
            body = b""
            headers = dict(exc.headers.items()) if exc.headers else {}
            status = exc.code
            final = current
            try:
                body = exc.read(max_body)
            except Exception:
                pass
        except Exception as exc:  # timeout, TLS ruim, reset...
            error = type(exc).__name__
            if _should_retry_tls(url, exc):
                return fetch(url, timeout=timeout, max_body=max_body,
                             allow_insecure=True, max_redirects=max_redirects)
            return HttpResponse(None, {}, b"", url, time.time() - started, error)
        location = headers.get("Location") or headers.get("location")
        if location and status in (301, 302, 303, 307, 308):
            current = urllib.parse.urljoin(final, location)
            continue
        return HttpResponse(status, headers, body, final, time.time() - started)
    return HttpResponse(None, {}, b"", current, time.time() - started, error)


_TLS_FALLBACK_ERRORS = ("SSLError", "SSLZeroReturnError", "UnknownProtocolError")


def _should_retry_tls(url: str, exc: Exception) -> bool:
    if not url.startswith("https://"):
        return False
    name = type(exc).__name__
    if name not in _TLS_FALLBACK_ERRORS and "WRONG_VERSION" not in str(exc):
        return False
    host = urllib.parse.urlsplit(url).hostname
    return bool(host) and not urllib.parse.urlsplit(url).path


def _ssl_context(insecure: bool = True) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers("DEFAULT@SECLEVEL=1")
    return ctx


# --------------------------------------------------------------------------- #
# TCP / banner
# --------------------------------------------------------------------------- #
def tcp_connect(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def grab_banner(host: str, port: int, timeout: float = 3.0, limit: int = 512) -> str:
    """Banner passivo; se vier vazio, tenta um probe mínimo em serviços faladores."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            probe = {25: b"EHLO probe.local\r\n", 110: b"CAPA\r\n",
                     143: b"a1 CAPABILITY\r\n", 220: b"", 21: b"",
                     8291: b"", 9100: b""}.get(port)
            if probe:
                sock.sendall(probe)
            chunks = []
            try:
                while len(b"".join(chunks)) < limit:
                    part = sock.recv(limit)
                    if not part:
                        break
                    chunks.append(part)
            except socket.timeout:
                pass
            except OSError:
                pass
            return b"".join(chunks).decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #
def tls_cert_info(host: str, port: int = 443, timeout: float = 6.0) -> Tuple[Optional[dict], str]:
    """Retorna (informações do certificado, erro). Não reclama de nome inválido."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        raw = ctx.wrap_socket(socket.create_connection((host, port), timeout=timeout),
                              server_hostname=host)
    except Exception as exc:
        return None, type(exc).__name__
    try:
        cert = raw.getpeercert() or {}
        der = raw.getpeercert(binary_form=True)
        info = {"cert": cert, "version": raw.version(), "cipher": raw.cipher(), "der": der}
        raw.close()
        return info, ""
    except Exception as exc:
        return None, type(exc).__name__


def negotiate_versions(host: str, port: int = 443) -> List[str]:
    """Quais versões de TLS o servidor aceita? Testado de baixo pra cima."""
    accepted: List[str] = []
    candidates = [("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                  ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]
    for label, version in candidates:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        try:
            with socket.create_connection((host, port), timeout=4.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    del tls
            accepted.append(label)
        except Exception:
            pass
    return accepted
