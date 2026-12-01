# NORD SMS — Admin Panel (separate Render service)
import os, re, json, time, secrets, hashlib
from functools import wraps
from datetime import datetime, timezone
import requests
from flask import Flask, request, redirect, url_for, session, jsonify, render_template_string
from werkzeug.security import generate_password_hash
from google.oauth2 import service_account
from google.auth.transport.requests import Request as GoogleRequest

app = Flask(__name__)
app.secret_key = os.getenv("SESSION_SECRET", "")
if not app.secret_key: raise RuntimeError("Set SESSION_SECRET.")
PORT = int(os.getenv("PORT", "10000"))
ADMIN_USER, ADMIN_PASS = os.getenv("ADMIN_USER", "admin"), os.getenv("ADMIN_PASS", "")
DB_URL, DB_SECRET = os.getenv("FIREBASE_DB_URL", "").rstrip("/"), os.getenv("FIREBASE_SECRET", "")
DB_PATH = os.getenv("FIREBASE_PATH", "nordsms").strip("/")
USER_PUBLIC_BASE_URL = os.getenv("USER_PUBLIC_BASE_URL", "").rstrip("/")
if not ADMIN_PASS: raise RuntimeError("Set ADMIN_PASS.")

def token():
    if not DB_SECRET: raise RuntimeError("FIREBASE_SECRET required.")
    scopes = ["https://www.googleapis.com/auth/firebase.database", "https://www.googleapis.com/auth/userinfo.email"]
    c = (service_account.Credentials.from_service_account_info(json.loads(DB_SECRET), scopes=scopes)
         if DB_SECRET.lstrip().startswith("{") else
         service_account.Credentials.from_service_account_file(DB_SECRET, scopes=scopes))
    c.refresh(GoogleRequest()); return c.token

def db(path="", method="GET", value=None):
    if not DB_URL: raise RuntimeError("FIREBASE_DB_URL required.")
    p = "/".join(x for x in (DB_PATH, path.strip("/")) if x)
    r = requests.request(method, f"{DB_URL}/{p}.json", params={"access_token": token()}, json=value, timeout=25)
    r.raise_for_status()
    return r.json() if r.content else None

def get(path, default=None):
    v = db(path); return default if v is None else v

def put(path, value): return db(path, "PUT", value)
def patch(path, value): return db(path, "PATCH", value)
def safe(s): return re.sub(r"[.$#\[\]/]", "_", str(s))
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def csrf():
    if not session.get("_csrf"): session["_csrf"] = secrets.token_urlsafe(24)
    return session["_csrf"]
def guard(fn):
    @wraps(fn)
    def inner(*a, **kw):
        if not session.get("admin"): return redirect(url_for("login"))
        if request.method == "POST":
            x = request.form.get("_csrf", "")
            if not x or not secrets.compare_digest(x, session.get("_csrf", "")): return "CSRF validation failed", 400
        return fn(*a, **kw)
    return inner
def note(msg): session.setdefault("notes", []).append(msg)

CSS = """
<meta name=viewport content="width=device-width,initial-scale=1"><style>
*{box-sizing:border-box}body{margin:0;background:#f3f5f9;color:#182333;font:14px Arial}.side{position:fixed;width:225px;inset:0 auto 0 0;background:white;padding:22px 14px;border-right:1px solid #e8edf2}.brand{font-size:21px;font-weight:900;margin:8px 10px 30px}.brand b{color:#21d4a0}.nav{display:block;padding:12px;border-radius:12px;color:#586477;text-decoration:none;font-weight:bold;margin:5px 0}.nav:hover,.active{background:#24d6a2;color:#064332}.main{margin-left:225px;padding:26px;max-width:1500px}.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:22px}h1{font-size:25px;margin:0 0 5px}h2{font-size:16px}.muted,.tiny{color:#8290a0}.tiny{font-size:11px}.card{background:white;border:1px solid #e7edf3;border-radius:17px;padding:19px;margin-bottom:15px;box-shadow:0 4px 18px #17233306}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}.label{font-size:10px;color:#8290a0;font-weight:bold;letter-spacing:1px}.stat{font-size:26px;font-weight:850;margin-top:9px}input{width:100%;padding:12px;border:1px solid #e0e7ef;border-radius:10px;margin:6px 0 13px}button,.btn{border:0;border-radius:10px;padding:11px 15px;background:#24d6a2;color:#063d30;font-weight:bold;cursor:pointer;text-decoration:none;display:inline-block}.secondary{background:#eef2f7;color:#465368}.danger{background:#fff0f0;color:#b43c3c}.flash{background:#eafff5;padding:12px;border-radius:10px;margin:10px 0}.tablewrap{overflow:auto}table{border-collapse:collapse;width:100%;min-width:650px}td,th{text-align:left;padding:12px;border-bottom:1px solid #edf0f4}th{font-size:10px;color:#8290a0;text-transform:uppercase}.pill{background:#e7fbf3;color:#14936c;border-radius:20px;padding:5px 9px;font-size:11px;font-weight:bold}.off{background:#fff0f0;color:#b43c3c}.row{display:flex;gap:8px}.row>*{flex:1}
@media(max-width:800px){.side{width:65px;padding:14px 5px}.brand{font-size:0}.brand b{font-size:22px}.nav{font-size:0;text-align:center}.nav:before{content:attr(data-icon);font-size:19px}.main{margin-left:65px;padding:14px 10px}.grid{grid-template-columns:repeat(2,1fr)}}
</style>
"""
def page(title, active, content):
    links = [("Dashboard","/dashboard","▦"),("Users","/users","♙"),("Payments","/payments","▤"),("Settings","/settings","⚙"),("Logout","/logout","↪")]
    side = '<aside class="side"><div class="brand">NORD <b>SMS</b></div>'
    for label, href, icon in links:
        side += f'<a class="nav {"active" if active==label else ""}" data-icon="{icon}" href="{href}">{icon} &nbsp; {label}</a>'
    side += '</aside>'
    flashes = "".join(f'<div class="flash">{m}</div>' for m in session.pop("notes", []))
    return render_template_string(CSS + side + '<main class="main"><div class="top"><div><h1>'+title+'</h1><span class="muted">NORD SMS · Admin Control Center</span></div><span class="pill">ADMIN</span></div>'+flashes+content+'</main>')

@app.get("/health")
def health(): return jsonify(ok=True, service="nord-sms-admin")
@app.route("/login", methods=["GET","POST"])
def login():
    err = ""
    if request.method == "POST":
        if request.form.get("username")==ADMIN_USER and secrets.compare_digest(request.form.get("password",""), ADMIN_PASS):
            session.clear(); session["admin"]=True; csrf(); return redirect("/dashboard")
        err = '<p class="flash">Invalid credentials.</p>'
    return render_template_string(CSS+'<main class="card" style="max-width:420px;margin:12vh auto"><h2>NORD SMS · Admin Login</h2>'+err+'<form method=post><input name=username placeholder=Username required><input name=password type=password placeholder=Password required><button>Sign in</button></form></main>')
@app.get("/logout")
def logout(): session.clear(); return redirect("/login")
@app.get("/")
def root(): return redirect("/dashboard")

@app.get("/dashboard")
@guard
def dashboard():
    users=get("users",{}) or {}; payments=get("payments",{}) or {}
    active=sum(1 for u in users.values() if u.get("status","active")=="active")
    bal=sum(float(u.get("balance",0) or 0) for u in users.values())
    pending=sum(1 for p in payments.values() if p.get("status")=="pending")
    c=f'<section class="grid"><div class="card"><div class="label">TOTAL USERS</div><div class="stat">{len(users)}</div></div><div class="card"><div class="label">ACTIVE USERS</div><div class="stat">{active}</div></div><div class="card"><div class="label">USER BALANCES</div><div class="stat">${bal:.4f}</div></div><div class="card"><div class="label">PENDING PAYMENTS</div><div class="stat">{pending}</div></div></section><section class="card"><h2>Quick actions</h2><a class="btn" href="/users">＋ Create / Manage Users</a> <a class="btn secondary" href="/settings">API Settings</a></section>'
    return page("Summary Dashboard","Dashboard",c)

@app.route("/users", methods=["GET","POST"])
@guard
def users():
    if request.method=="POST":
        username=request.form.get("username","").strip()
        password=request.form.get("password","")
        email=request.form.get("email","").strip().lower()
        name=request.form.get("name","").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}",username) or len(password)<8 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",email) or not name:
            note("Enter a valid email, name, username (3–32 safe characters), and password (at least 8 characters).")
        else:
            uid=safe(username.lower()); allu=get("users",{}) or {}
            email_taken=any(isinstance(existing,dict) and str(existing.get("email","")).lower()==email for existing in allu.values())
            if uid in allu: note("Username already exists.")
            elif email_taken: note("Email address is already registered.")
            else:
                key="vlt_"+secrets.token_urlsafe(32)
                u={"username":username,"email":email,"name":name,"password_hash":generate_password_hash(password),
                   "api_key":key,"api_key_hash":sha(key),"status":"active","balance":float(request.form.get("balance") or 0),
                   "created_at":int(time.time()),"role":"user"}
                patch("users",{uid:u}); patch("api_keys",{sha(key):uid}); note("User created. They can unlock their personal API key in Profile.")
        return redirect("/users")
    allu=get("users",{}) or {}; rows=""
    for uid,u in allu.items():
        st=u.get("status","active")
        rows+=f'<tr><td><b>{u.get("username","")}</b><div class=tiny>{uid}</div></td><td>{u.get("email","")}</td><td>${float(u.get("balance",0) or 0):.4f}</td><td><span class="pill {"off" if st!="active" else ""}">{st}</span></td><td><form method=post action="/users/{uid}/action"><input type=hidden name=_csrf value="{csrf()}"><button name=action value=toggle class=secondary>{"Activate" if st!="active" else "Suspend"}</button> <button name=action value=key class=secondary>Reset Key</button> <button name=action value=api_lock class=secondary>{"Unlock API" if u.get("api_key_locked",False) else "Lock API"}</button> <button name=action value=delete class=danger >Delete</button></form></td></tr>'
    c=f'<section class="card"><h2>Create user</h2><form method=post><input type=hidden name=_csrf value="{csrf()}"><div class=row><input name=email type=email placeholder="Email address" required><input name=name placeholder="Full name" required></div><div class=row><input name=username placeholder="Username (3–32 characters)" required minlength=3 maxlength=32><input name=password type=password placeholder="Password (8+ characters)" required minlength=8></div><input name=balance type=number step=0.0001 min=0 value=0 placeholder="Starting balance"><button>Create User</button></form></section><section class="card"><h2>Users ({len(allu)})</h2><div class=tablewrap><table><tr><th>User</th><th>Email</th><th>Balance</th><th>Status</th><th>Actions</th></tr>{rows or "<tr><td colspan=5>No users created.</td></tr>"}</table></div></section>'
    return page("User Management","Users",c)

@app.post("/users/<uid>/action")
@guard
def user_action(uid):
    u=get("users/"+uid)
    if not u: note("User not found."); return redirect("/users")
    action=request.form.get("action")
    if action=="toggle":
        u["status"]="suspended" if u.get("status","active")=="active" else "active"; put("users/"+uid,u)
    elif action=="api_lock":
        u["api_key_locked"] = not bool(u.get("api_key_locked", False))
        put("users/"+uid,u)
        note("User API key locked." if u["api_key_locked"] else "User API key unlocked.")
    elif action=="key":
        if u.get("api_key_hash"): db("api_keys/"+u["api_key_hash"],"DELETE")
        key="vlt_"+secrets.token_urlsafe(32); u["api_key"]=key; u["api_key_hash"]=sha(key)
        put("users/"+uid,u); patch("api_keys",{sha(key):uid}); note("API key regenerated.")
    elif action=="delete":
        if u.get("api_key_hash"): db("api_keys/"+u["api_key_hash"],"DELETE")
        db("users/"+uid,"DELETE"); note("User deleted.")
    return redirect("/users")

@app.get("/payments")
@guard
def payments():
    ps=get("payments",{}) or {}; rows=""
    for pid,p in ps.items():
        rows+=f'<tr><td>{pid}</td><td>{p.get("username","")}</td><td>${float(p.get("amount",0)):.4f}</td><td>{p.get("type","")}</td><td>{p.get("status","")}</td></tr>'
    return page("Payment History","Payments",f'<section class="card"><h2>Payment ledger</h2><div class=tablewrap><table><tr><th>Reference</th><th>User</th><th>Amount</th><th>Type</th><th>Status</th></tr>{rows or "<tr><td colspan=5>No records.</td></tr>"}</table></div><p class=tiny>Entries are written by the payment workflow or authorized admin adjustments.</p></section>')

@app.get("/settings")
@guard
def settings():
    c=f'<section class="card"><h2>Master API configuration</h2><p>The Master API URL and key must be configured as private environment variables in the <b>User Render service</b>. They are never displayed to users or stored in their profile.</p><p>Provider status: <span class="pill">Configured in User service</span></p><p>User-facing Base URL:</p><input readonly value="{USER_PUBLIC_BASE_URL or "Set USER_PUBLIC_BASE_URL"}"><p class=tiny>Set USER_PUBLIC_BASE_URL to the public URL of the User Render service. The User service uses MASTER_API_BASE_URL and MASTER_API_KEY to proxy provider requests.</p></section><section class="card"><h2>Shared database</h2><p>Firebase path: <b>{DB_PATH}</b></p><p class=tiny>Both services must use identical FIREBASE_DB_URL, FIREBASE_SECRET and FIREBASE_PATH.</p></section>'
    return page("System Settings","Settings",c)

@app.errorhandler(Exception)
def errors(e):
    app.logger.exception("Admin error"); return "Server error. Check Render logs.",500
if __name__=="__main__": app.run(host="0.0.0.0",port=PORT)
