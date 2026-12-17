"""Detección de soft-404 (catch-all) para crawler y fuzzers."""
from __future__ import annotations

import hashlib
import re
import uuid

import requests

_session = requests.Session()
_baseline_cache = {}


def signature(resp):
    body = resp.content or b""
    title = ""
    m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if m:
        title = m.group(1).decode("utf-8", errors="ignore").strip().lower()[:120]
    return {
        "status": resp.status_code,
        "length": len(body),
        "hash": hashlib.sha1(body).hexdigest(),
        "title": title,
    }


def is_soft404(cand, base):
    if not base or not cand:
        return False
    if cand["status"] != base["status"]:
        return False
    if base["length"] == 0:
        return cand["hash"] == base["hash"]
    if cand["hash"] == base["hash"]:
        return True
    if base["title"] and cand["title"] == base["title"]:
        tol = max(64, int(base["length"] * 0.10))
        if abs(cand["length"] - base["length"]) <= tol:
            return True
    if not base["title"]:
        tol = max(64, int(base["length"] * 0.05))
        if abs(cand["length"] - base["length"]) <= tol:
            return True
    return False


def baseline_for(target):
    if target in _baseline_cache:
        return _baseline_cache[target]
    url = target.rstrip("/") + "/octo-rand-" + uuid.uuid4().hex[:12]
    try:
        r = _session.get(url, timeout=5, allow_redirects=False)
        sig = signature(r)
    except Exception:
        sig = None
    _baseline_cache[target] = sig
    return sig


def is_url_soft404(url, target):
    if not url.startswith(("http://", "https://")):
        url = target.rstrip("/") + "/" + url.lstrip("/")
    base = baseline_for(target)
    if not base:
        return False
    try:
        r = _session.get(url, timeout=5, allow_redirects=False)
    except Exception:
        return False
    return is_soft404(signature(r), base)


def clear_cache():
    _baseline_cache.clear()
