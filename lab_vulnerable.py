from flask import Flask, request, Response
import time

app = Flask(__name__)

@app.after_request
def no_sec_headers(resp):
    resp.headers["Server"] = "Apache/2.4.49 (Unix)"
    # Sin CSP, sin X-Frame-Options, sin HSTS...
    return resp

@app.route("/")
def index():
    return f"""<html><head><title>Lab Demo</title>
    <script src="/static/app.js"></script></head>
    <body><h1>Tienda Demo</h1>
    <a href="/search?q=test">Buscar</a>
    <a href="/product?id=1">Producto</a>
    <a href="/view?file=about">Ver archivo</a>
    <a href="/ping?cmd=localhost">Ping</a>
    <form action="/search" method="GET">
      <input name="q" placeholder="Buscar">
      <button>Enviar</button>
    </form>
    <form action="/login" method="POST">
      <input name="user"><input name="pass" type="password">
    </form>
    </body></html>"""

@app.route("/static/app.js")
def js():
    return Response("""
    fetch('/api/v1/users').then(r=>r.text());
    fetch('/internal/debug');
    """, mimetype="application/javascript")

@app.route("/robots.txt")
def robots():
    return "User-agent: *\nDisallow: /admin\nDisallow: /backup\n"

@app.route("/search")
def search():
    q = request.args.get("q", "")
    if "'" in q or '"' in q:
        return f"<html><body>Error: You have an error in your SQL syntax near '{q}'; check MySQL server version</body></html>"
    return f"<html><body>Resultados para: {q}</body></html>"

@app.route("/product")
def product():
    pid = request.args.get("id", "1")
    if "sleep(" in pid.lower():
        time.sleep(3)
    if "'" in pid or '"' in pid:
        return "<html>Warning: mysql_fetch_assoc() expects parameter 1 to be resource, SQL syntax error</html>"
    return f"<html><body>Producto {pid}</body></html>"

@app.route("/view")
def view():
    f = request.args.get("file", "")
    if "passwd" in f or "php://filter" in f:
        return "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n[extensions]\n"
    return f"<html><body>Contenido: {f}</body></html>"

@app.route("/ping")
def ping():
    c = request.args.get("cmd", "")
    if "id" in c or "whoami" in c:
        return "uid=0(root) gid=0(root) groups=0(root)"
    return f"<html><body>Ping a {c}</body></html>"

@app.route("/api/v1/users")
def api_users():
    return Response('{"users":["admin","test"]}', mimetype="application/json")

@app.route("/admin")
@app.route("/.env")
@app.route("/backup.zip")
@app.route("/login", methods=["GET", "POST"])
def bait():
    return "<html><body>Panel interno</body></html>"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8088, debug=False)
