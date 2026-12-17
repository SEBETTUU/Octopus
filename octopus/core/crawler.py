import re
import urllib.parse
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

COMMON_PATHS = [
    "admin", "administrator", "login", "logout", "signin", "signup", "register",
    "api", "api/v1", "api/v2", "api/v3", "v1", "v2", "v3",
    "graphql", "graphiql", "swagger", "swagger-ui", "swagger.json", "openapi.json", "api-docs",
    ".env", ".git/config", ".git/HEAD", ".svn", ".DS_Store",
    "backup.zip", "backup.tar.gz", "config.php", "config.json", "config.yml",
    "robots.txt", "sitemap.xml", ".well-known/security.txt",
    "phpinfo.php", "debug", "status", "health", "actuator", "actuator/env",
    "wp-admin", "wp-login.php", "wp-json/wp/v2/users", "xmlrpc.php",
    "console", "manager/html", "jenkins", "server-status"
]

def _extract_params(url):
    q = urlparse(url).query
    if not q:
        return []
    return [k for k, _ in urllib.parse.parse_qsl(q, keep_blank_values=True)]

def crawl_target(target, max_urls=60, max_js=8, timeout=8):
    target = (target or "").strip()
    base = target if target.startswith(("http://", "https://")) else f"http://{target}"
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Octopus-Crawler)"})
    session.verify = False

    found_urls = set()
    params_by_url = {}
    forms = []
    js_files = []
    errors = []
    base_host = urlparse(base).netloc.lower()

    def safe_get(url, **kw):
        try:
            return session.get(url, timeout=timeout, **kw)
        except Exception as e:
            errors.append(f"{url}: {str(e)[:100]}")
            return None

    def process_html(html, source_url):
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            full = urljoin(source_url, href)
            if urlparse(full).netloc.lower() == base_host:
                found_urls.add(full)
                ps = _extract_params(full)
                if ps:
                    params_by_url.setdefault(full, set()).update(ps)
        for form in soup.find_all("form"):
            action = form.get("action") or source_url
            full_action = urljoin(source_url, action)
            method = (form.get("method") or "GET").upper()
            inputs = []
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if name:
                    inputs.append({"name": name, "type": inp.get("type", "text")})
                    params_by_url.setdefault(full_action, set()).add(name)
            forms.append({"action": full_action, "method": method, "inputs": inputs})
        for s in soup.find_all("script", src=True):
            full = urljoin(source_url, s["src"])
            if urlparse(full).netloc.lower() == base_host:
                js_files.append(full)

    root = safe_get(base)
    if not root:
        return {"urls": [], "params": {}, "forms": [], "js_endpoints": [], "errors": errors[:10]}
    found_urls.add(base)
    process_html(root.text, base)

    for path in COMMON_PATHS:
        url = urljoin(base + "/", path.lstrip("/"))
        r = safe_get(url, allow_redirects=False)
        if r and r.status_code < 400:
            found_urls.add(url)

    for probe in ("/robots.txt", "/sitemap.xml"):
        r = safe_get(base + probe)
        if r and r.status_code == 200:
            found_urls.add(base + probe)
            if probe == "/robots.txt":
                for line in r.text.splitlines():
                    if line.lower().startswith(("disallow:", "allow:")):
                        p = line.split(":", 1)[1].strip()
                        if p and "*" not in p:
                            found_urls.add(urljoin(base + "/", p.lstrip("/")))

    to_visit = [u for u in list(found_urls) if u != base][:max_urls]
    for url in to_visit:
        if len(found_urls) >= max_urls * 2:
            break
        r = safe_get(url)
        if r and "html" in (r.headers.get("Content-Type", "") or "").lower():
            process_html(r.text, url)

    js_endpoints = set()
    for js in list(set(js_files))[:max_js]:
        r = safe_get(js)
        if not r:
            continue
        text = r.text or ""
        for m in re.finditer(r'["\'](/[a-zA-Z0-9_\-/\.]{2,80})["\']', text):
            js_endpoints.add(m.group(1))
        for m in re.finditer(r'(?:fetch|axios\.(?:get|post|put|delete)|\.ajax)\s*\(\s*["\']([^"\']{2,120})["\']', text):
            js_endpoints.add(m.group(1))

    for ep in js_endpoints:
        if ep.startswith("/"):
            found_urls.add(urljoin(base + "/", ep.lstrip("/")))

    return {
        "urls": sorted(found_urls)[:max_urls * 3],
        "params": {k: sorted(v) for k, v in params_by_url.items()},
        "forms": forms[:30],
        "js_endpoints": sorted(js_endpoints)[:50],
        "errors": errors[:10],
    }
