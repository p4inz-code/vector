"""Thread-safe per-scan context cache shared across Vector OSINT modules."""
from __future__ import annotations

import hashlib
import re
import socket
import threading
from dataclasses import dataclass, field

from net_guard import is_target_explicitly_local, safe_get


@dataclass
class RootSnapshot:
    base_url: str = ""
    status_code: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    html: str = ""
    title: str = ""
    body_hash: str = ""


class TargetContext:
    def __init__(self, target: str) -> None:
        self.target = target
        self.allow_private = is_target_explicitly_local(target)
        self._lock = threading.Lock()
        self._ips: list[str] | None = None
        self._root: RootSnapshot | None = None
        self.subdomains: set[str] = set()

    def get_ips(self) -> list[str]:
        with self._lock:
            if self._ips is not None:
                return list(self._ips)
        ips: list[str] = []
        try:
            infos = socket.getaddrinfo(self.target, None)
            seen = []
            for info in infos:
                addr = info[4][0].split("%")[0]
                if addr not in seen:
                    seen.append(addr)
            ips = seen
        except Exception:
            ips = []
        with self._lock:
            if self._ips is None:
                self._ips = ips
            return list(self._ips)

    def get_root(self) -> RootSnapshot:
        with self._lock:
            if self._root is not None:
                return self._root

        snap = RootSnapshot()
        for scheme in ("https", "http"):
            url = f"{scheme}://{self.target}"
            try:
                resp = safe_get(
                    url,
                    timeout=8.0,
                    max_bytes=1_048_576,
                    allow_private=self.allow_private,
                )
                if resp is not None:
                    title_m = re.search(
                        r"<title[^>]*>(.*?)</title>",
                        resp.text[:50000],
                        re.IGNORECASE | re.DOTALL,
                    )
                    title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:160] if title_m else ""
                    bhash = hashlib.sha256(
                        resp.text[:65536].encode("utf-8", errors="ignore")
                    ).hexdigest()
                    snap = RootSnapshot(
                        base_url=f"{scheme}://{self.target}",
                        status_code=resp.status_code,
                        headers=resp.headers,
                        html=resp.text,
                        title=title,
                        body_hash=bhash,
                    )
                    break
            except Exception:
                continue

        with self._lock:
            if self._root is None:
                self._root = snap
            return self._root


_ctx_lock = threading.Lock()
_contexts: dict[str, TargetContext] = {}


def reset_context(target: str) -> TargetContext:
    with _ctx_lock:
        ctx = TargetContext(target)
        _contexts[target.lower()] = ctx
        return ctx


def get_context(target: str) -> TargetContext:
    key = target.lower()
    with _ctx_lock:
        ctx = _contexts.get(key)
        if ctx is None:
            ctx = TargetContext(target)
            _contexts[key] = ctx
        return ctx
