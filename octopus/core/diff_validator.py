import time
import requests

requests.packages.urllib3.disable_warnings()

def baseline_response(session, url, timeout=7):
    try:
        t0 = time.time()
        r = session.get(url, timeout=timeout, verify=False, allow_redirects=False)
        return {
            "status": r.status_code,
            "len": len(r.text or ""),
            "time": time.time() - t0,
            "text": r.text or "",
            "headers": dict(r.headers),
        }
    except Exception:
        return None

def is_significant_diff(base, resp, payload=""):
    if not resp:
        return False
    status = resp.status_code
    text = resp.text or ""
    if base:
        if status != base["status"] and status in (200, 500):
            return True
        if abs(len(text) - base["len"]) > 60:
            return True
    if payload:
        if payload in text:
            return True
        if payload.replace("<", "‹") in text:
            return True
    return False
