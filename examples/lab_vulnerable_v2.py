import base64
import hashlib
import hmac
import json
import time

from flask import Flask, Response, make_response, redirect, request

app = Flask(__name__)

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def _make_jwt(header: dict, payload: dict, secret: bytes = b"") -> str:
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    msg = f"{h}.{p}".encode()
    if header.get("alg", "").upper() == "NONE":
        return f"{h}.{p}."
    sig = hmac.new(secret, msg, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"

JWT_NONE = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "admin", "role": "admin"})
JWT_WEAK = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "user", "role": "user"}, b"secret")

@app.after_request
def headers(resp):
    resp.headers["Server"] = "Apache/2.4.49 (Unix)"
    if request.headers.get("Origin") == "https://evil.example":
        resp.headers["Access-Control-Allow-Origin"] = "https://evil.example"
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp

@app.route("/", methods=["GET", "OPTIONS", "TRACE"])
def index():
    if request.method == "OPTIONS":
        r = make_response("", 200)
        r.headers["Allow"] = "GET, POST, OPTIONS, TRACE"
        return r
    if request.method == "TRACE":
        return Response("TRACE / HTTP/1.1", status=200, mimetype="text/plain")
    r = make_response("""<html><body>
    <h1>Lab V2</h1>
    <a href="/search?q=test">Buscar</a>
    <a href="/product?id=1">Producto</a>
    <a href="/view?file=about">Ver</a>
    <a href="/ping?cmd=localhost">Ping</a>
    <a href="/greet?name=hola">Saludo</a>
    <a href="/go?next=https://example.com">Redir</a>
    <a href="/profile?id=1">Perfil</a>
    <a href="/fetch?url=http://127.0.0.1:8088/robots.txt">Fetch</a>
    <a href="/jwt-none">JWT None</a>
    <a href="/jwt-weak">JWT Weak</a>
    <form action="/login" method="POST">
      <input name="username"><input name="password" type="password">
      <button>Login</button>
    </form>
    <form action="/search" method="GET"><input name="q"><button>Buscar</button></form>
    <script src="/static/app.js"></script>
    </body></html>""")
    r.set_cookie("session", "guest", httponly=False)
    return r

@app.route("/static/app.js")
def js():
    return Response(
        "fetch('/api/v1/users'); fetch('/api/items',{method:'POST'});",
        mimetype="application/javascript",
    )

@app.route("/robots.txt")
def robots():
    return "User-agent: *\nDisallow: /admin\nDisallow: /backup\n"

@app.route("/search")
def search():
    q = request.args.get("q", "")
    if "'" in q or '"' in q:
        return "Error: You have an error in your SQL syntax near '...'; mysql_fetch_assoc()"
    return f"<html><body>Resultados para: {q}</body></html>"

@app.route("/product")
def product():
    pid = request.args.get("id", "1")
    if "sleep(" in pid.lower():
        time.sleep(3)
    if "'" in pid or '"' in pid:
        return "Warning: mysql_fetch_assoc() expects parameter 1 to be resource, SQL syntax error"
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

@app.route("/greet")
def greet():
    n = request.args.get("name", "")
    if "{{7*7}}" in n or "${7*7}" in n:
        return "Hola 49"
    return f"<html><body>Hola {n}</body></html>"

@app.route("/go")
def go():
    nxt = request.args.get("next", "/")
    return redirect(nxt, code=302)

@app.route("/fetch")
def fetch():
    u = request.args.get("url", "")
    if "robots.txt" in u:
        return "User-agent: *\nDisallow: /admin\n"
    return f"<html><body>Fetched {u}</body></html>"

@app.route("/profile")
def profile():
    pid = request.args.get("id", "1")
    users = {"1": "alice", "2": "bob", "3": "admin"}
    name = users.get(pid, "unknown")
    return f"<html><body>Perfil de {name} (id={pid})</body></html>"

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return "<form method=post><input name=username><input name=password type=password></form>"
    u = request.form.get("username", "")
    p = request.form.get("password", "")
    if u == "admin" and p == "admin":
        resp = make_response(redirect("/dashboard"))
        resp.set_cookie("session", "admin_token", httponly=False)
        return resp
    return "Invalid credentials", 401

@app.route("/dashboard")
def dashboard():
    if request.cookies.get("session") != "admin_token":
        return "Denied", 403
    return "<html><body>Dashboard admin</body></html>"

@app.route("/admin")
def admin():
    if request.cookies.get("session") != "admin_token":
        return "Access denied", 403
    return "<html><body>Panel admin</body></html>"

@app.route("/api/v1/users")
def api_users():
    return Response('{"users":["admin","test"]}', mimetype="application/json")

@app.route("/api/items", methods=["POST"])
def api_items():
    data = request.get_json(silent=True) or {}
    if "'" in str(data.get("id", "")) or "'" in str(data.get("q", "")):
        return Response('{"error":"SQL syntax error near id"}', status=500, mimetype="application/json")
    if "{{7*7}}" in str(data):
        return Response('{"msg":"Hola 49"}', mimetype="application/json")
    return Response('{"items":["a","b"]}', mimetype="application/json")

@app.route("/api/data")
def api_data():
    resp = Response('{"secret":"ok"}', mimetype="application/json")
    resp.headers["Access-Control-Allow-Origin"] = "https://evil.example"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp

@app.route("/jwt-none")
def jwt_none():
    return Response(f'{{"token":"{JWT_NONE}"}}', mimetype="application/json")

@app.route("/jwt-weak")
def jwt_weak():
    return Response(f'{{"token":"{JWT_WEAK}"}}', mimetype="application/json")

@app.route("/package.json")
def package_json():
    return Response('{"name":"lab-vulnerable","version":"1.0.0"}', mimetype="application/json")

@app.route("/.git/HEAD")
def git_head():
    return Response("ref: refs/heads/main\n", mimetype="text/plain")

@app.route("/swagger.json")
@app.route("/openapi.json")
@app.route("/api-docs")
def swagger():
    return Response(
        '{"openapi":"3.0.0","info":{"title":"Lab API","version":"1.0"},"paths":{"/api/v1/users":{}}}',
        mimetype="application/json",
    )

@app.route("/graphql", methods=["GET", "POST"])
@app.route("/graphiql", methods=["GET", "POST"])
def graphql():
    if request.method == "POST":
        return Response(
            '{"data":{"__schema":{"types":[{"name":"Query"},{"name":"User"}]}}}',
            mimetype="application/json",
        )
    return "GraphiQL"

@app.route("/.env")
@app.route("/backup.zip")
@app.route("/backup")
@app.route("/internal/debug")
def bait():
    return "sensitive file"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8088, debug=False)
