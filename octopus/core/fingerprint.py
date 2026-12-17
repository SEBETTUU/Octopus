import re
import requests

requests.packages.urllib3.disable_warnings()

HEADER_SIGNS = {
    "cloudflare": ["cf-ray", "cloudflare"],
    "akamai": ["akamai", "akamaighost"],
    "nginx": ["nginx"],
    "apache": ["apache"],
    "iis": ["microsoft-iis", "asp.net"],
    "tomcat": ["coyote", "tomcat"],
    "express": ["express"],
    "flask": ["werkzeug"],
    "php": ["php"],
    "django": ["csrftoken", "django"],
    "rails": ["rails", "csrf-token"],
    "laravel": ["laravel_session"],
}

BODY_SIGNS = {
    "wordpress": [r"wp-content", r"wp-includes", r"/wp-json"],
    "drupal": [r"Drupal\.settings", r"sites/default/files"],
    "joomla": [r"/media/system/js", r"Joomla"],
    "django": [r"csrfmiddlewaretoken"],
    "nextjs": [r"__NEXT_DATA__", r"_next/static"],
    "react": [r"react-dom", r"__REACT"],
    "vue": [r"vue\.runtime", r"__VUE__"],
    "angular": [r"ng-version", r"ng-app"],
    "jquery": [r"jquery"],
    "bootstrap": [r"bootstrap\.min"],
    "graphql": [r"graphql", r"graphiql"],
    "swagger": [r"swagger-ui", r"swagger\.json"],
    "openapi": [r"openapi\.json", r"api-docs"],
}

def fingerprint_target(target, timeout=10):
    target = (target or "").strip()
    base = target if target.startswith(("http://", "https://")) else f"http://{target}"
    tech = set()
    headers_seen = {}
    status = None
    try:
        r = requests.get(base, timeout=timeout, verify=False,
                         headers={"User-Agent": "Mozilla/5.0 Octopus-FP"})
        status = r.status_code
        headers_seen = {k.lower(): v for k, v in r.headers.items()}
        body = (r.text or "").lower()
        cookies = "; ".join(r.cookies.keys()).lower() if r.cookies else ""
        combined = body + "\n" + cookies
        for tech_name, keys in HEADER_SIGNS.items():
            for k in keys:
                if k in headers_seen or any(k in str(v).lower() for v in headers_seen.values()):
                    tech.add(tech_name)
                    break
        for tech_name, patterns in BODY_SIGNS.items():
            for pat in patterns:
                if re.search(pat, combined, re.IGNORECASE):
                    tech.add(tech_name)
                    break
    except Exception as e:
        return {"tech": [], "headers": {}, "waf": False, "status": None, "error": str(e)[:200]}
    return {
        "tech": sorted(tech),
        "headers": headers_seen,
        "waf": ("cloudflare" in tech) or ("akamai" in tech),
        "status": status,
    }
