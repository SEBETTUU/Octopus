PLAYBOOKS = {
    "apache": ["/.htaccess", "/server-status", "/server-info", "/cgi-bin/"],
    "tomcat": ["/manager/html", "/host-manager/html", "/jmx-console", "/docs/"],
    "php": ["/phpinfo.php", "/info.php", "/.env", "/composer.json", "/vendor/"],
    "wordpress": ["/wp-login.php", "/wp-json/wp/v2/users", "/xmlrpc.php", "/wp-admin/"],
    "drupal": ["/CHANGELOG.txt", "/user/login", "/sites/default/"],
    "joomla": ["/administrator/", "/configuration.php~", "/components/"],
    "flask": ["/console", "/debug", "/api/", "/static/"],
    "django": ["/admin/", "/api/", "/__debug__/", "/static/"],
    "express": ["/api/", "/graphql", "/package.json", "/.env"],
    "nextjs": ["/_next/", "/api/", "/.env.local"],
    "graphql": ["/graphql", "/graphiql", "/api/graphql"],
    "swagger": ["/swagger.json", "/openapi.json", "/api-docs", "/v3/api-docs"],
    "nginx": ["/nginx_status", "/.git/HEAD"],
    "iis": ["/web.config", "/trace.axd", "/elmah.axd"],
}

AUTH_PROBES = [
    "/admin", "/dashboard", "/panel", "/internal", "/settings",
    "/api/v1/users", "/api/users", "/api/admin", "/profile", "/account",
]

def paths_for_tech(tech_list):
    out = []
    seen = set()
    for t in (tech_list or []):
        key = str(t).lower().strip()
        for p in PLAYBOOKS.get(key, []):
            if p not in seen:
                seen.add(p)
                out.append(p)
    return out

def authenticated_probes():
    return list(AUTH_PROBES)
