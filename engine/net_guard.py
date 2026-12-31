"""Network safety and SSRF guardrails for Vector OSINT HTTP probes."""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import requests

ALLOWED_SCHEMES = ("http", "https")
DEFAULT_MAX_BYTES = 1_572_864  # 1.5 MB


@dataclass
class SafeResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    text: str
    content: bytes


def is_global_ip(raw_ip: str) -> bool:
    """Return True only when raw_ip parses as a publicly routable IP address."""
    try:
        ip = ipaddress.ip_address(raw_ip.strip().split("%")[0])
        return bool(ip.is_global)
    except ValueError:
        return False


def is_target_explicitly_local(target: str) -> bool:
    """Allow local probing only when the user explicitly specified a local IP or localhost."""
    host = target.strip().lower().split("/")[0].split(":")[0]
    if host in ("localhost", "ip6-localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return not ip.is_global
    except ValueError:
        return False


def is_blocked_url(url: str, allow_private: bool = False) -> bool:
    """Reject non-HTTP schemes, metadata hosts, and private/loopback DNS resolutions."""
    try:
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ALLOWED_SCHEMES:
            return True
        host = (parsed.hostname or "").lower()
        if not host or host in ("localhost", "ip6-localhost", "metadata.google.internal"):
            return not allow_private

        try:
            ip = ipaddress.ip_address(host)
            if allow_private:
                return False
            return not ip.is_global
        except ValueError:
            pass

        if allow_private:
            return False

        infos = socket.getaddrinfo(host, None)
        if not infos:
            return True
        for info in infos:
            addr = info[4][0]
            if not is_global_ip(addr):
                return True
        return False
    except Exception:
        return True


def safe_get(
    url: str,
    *,
    timeout: float = 8.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
    headers: dict[str, str] | None = None,
    allow_redirects: bool = True,
    allow_private: bool = False,
    verify: bool = True,
    method: str = "GET",
) -> SafeResponse | None:
    """Perform an SSRF-checked HTTP request with manual redirect validation and byte cap."""
    current = url
    for _hop in range(4):
        if is_blocked_url(current, allow_private=allow_private):
            return None

        req_kwargs = {
            "timeout": timeout,
            "stream": True,
            "allow_redirects": False,
        }
        if headers:
            req_kwargs["headers"] = headers
        if not verify:
            req_kwargs["verify"] = False

        try:
            resp = requests.request(method, current, **req_kwargs)
        except requests.RequestException:
            return None
        try:
            is_redir = 300 <= resp.status_code < 400 and "Location" in resp.headers
            if is_redir and allow_redirects:
                nxt = urljoin(current, resp.headers.get("Location", ""))
                resp.close()
                if not nxt or is_blocked_url(nxt, allow_private=allow_private):
                    return None
                current = nxt
                continue

            chunks: list[bytes] = []
            total = 0
            if method.upper() != "HEAD" and max_bytes > 0:
                for chunk in resp.iter_content(chunk_size=16384):
                    if not chunk:
                        continue
                    take = min(len(chunk), max_bytes - total)
                    chunks.append(chunk[:take])
                    total += take
                    if total >= max_bytes:
                        break
            raw = b"".join(chunks)
            encoding = resp.encoding or "utf-8"
            txt = raw.decode(encoding, errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return SafeResponse(
                url=current,
                status_code=resp.status_code,
                headers=hdrs,
                text=txt,
                content=raw,
            )
        finally:
            try:
                resp.close()
            except Exception:
                pass
    return None
