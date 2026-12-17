"""Normalización canónica de targets para OCTOPUS."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_HTTP_PORTS = {"80", "3000", "5000", "8000", "8001", "8080", "8081", "8088", "8888", "9000", "9090"}
_LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def normalize_target(raw, default_scheme="https"):
    """Devuelve URL canónica: esquema y host en minúsculas, sin slash final.

    - 'freddyscan.com'                -> 'https://freddyscan.com'
    - 'Https://freddyscan.com/'       -> 'https://freddyscan.com'
    - 'freddyscan.com:8080'           -> 'http://freddyscan.com:8080'
    - 'http://127.0.0.1:8088/'        -> 'http://127.0.0.1:8088'
    - conserva path/query si los hay; quita puertos por defecto (80/443)
    """
    if raw is None:
        return ""
    s = str(raw).strip()
    if not s:
        return ""

    if not _SCHEME_RE.match(s):
        try:
            probe = urlsplit("//" + s)
            probe_host = (probe.hostname or "").lower()
            probe_port = probe.port
        except ValueError:
            probe_host = ""
            probe_port = None
        scheme = default_scheme
        if probe_host in _LOOPBACK:
            if probe_port != 443:
                scheme = "http"
        elif probe_port is not None and str(probe_port) in _HTTP_PORTS:
            scheme = "http"
        s = f"{scheme}://{s}"

    try:
        parts = urlsplit(s)
        port = parts.port
    except ValueError:
        return ""

    scheme = (parts.scheme or default_scheme).lower()
    host = (parts.hostname or "").lower()
    if not host:
        return ""

    host_fmt = f"[{host}]" if ":" in host else host
    is_default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host_fmt if (port is None or is_default_port) else f"{host_fmt}:{port}"

    path = (parts.path or "").rstrip("/")

    return urlunsplit((scheme, netloc, path, parts.query, ""))


def target_host(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
