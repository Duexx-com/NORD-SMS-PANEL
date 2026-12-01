# NORD SMS - Admin Panel (Render service #2)
# Env: SESSION_SECRET, ADMIN_USER, ADMIN_PASS, FIREBASE_DB_URL, FIREBASE_SECRET, FIREBASE_PATH (same values as the User service),
#      USER_PUBLIC_BASE_URL, COOKIE_SECURE (set 0 only for local http testing)
# Run with: gunicorn Admin:app --workers 1 --threads 4
import os, re, json, time, secrets, hashlib, threading, html
from functools import wraps
from datetime import datetime, timezone, timedelta
import requests
from flask import Flask, request, redirect, session, jsonify
from werkzeug.security import generate_password_hash
from google.oauth2 import service_account
from google.auth.transport.requests import Request as GReq

app = Flask(__name__)
app.secret_key = os.getenv("SESSION_SECRET", "")
if not app.secret_key:
    raise RuntimeError("Set SESSION_SECRET.")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "1") != "0", PERMANENT_SESSION_LIFETIME=timedelta(hours=12))
PORT = int(os.getenv("PORT", "10000"))
ADMIN_USER, ADMIN_PASS = os.getenv("ADMIN_USER", "admin"), os.getenv("ADMIN_PASS", "")
if not ADMIN_PASS:
    raise RuntimeError("Set ADMIN_PASS.")
DB_URL, DB_SECRET = os.getenv("FIREBASE_DB_URL", "").rstrip("/"), os.getenv("FIREBASE_SECRET", "")
DB_PATH = os.getenv("FIREBASE_PATH", "nordsms").strip("/")
USER_URL = os.getenv("USER_PUBLIC_BASE_URL", "").rstrip("/")

DEFAULTS = dict(
    site_name="NORD SMS", badge_text="NORD", tagline="Premium SMS access", logo="", accent="#ef4444", ok_color="#16a34a", theme="light",
    welcome_title="Welcome Back", welcome_sub="Sign in to manage your account", announce_title="Welcome to NORD SMS!",
    announce_text="Fast number delivery, smooth performance and reliable payments.", telegram="", bdt_rate="100", otp_rate="0.02",
    timeout_min="10", tz="6", access_mode="coming_soon", access_msg="Contact your admin for group access and active ranges.",
    maintenance="0", maint_msg="We are updating the system. Please check back soon.", dev_title="Are you a developer?",
    dev_text="Use the personal API to get numbers and read OTPs from your own app.", forgot_msg="Contact the administrator to reset your password.",
    passkey_msg="Passkey sign-in is not available yet.", hidden="", api_limit="60", wd_step="0.5", api_default="0")
DEFAULT_GW = {"usdt_sol": {"name": "USDT SOL Network", "desc": "USDT on Solana - fast settlement, low network fees.", "min": 0.5, "max": 500, "enabled": 1,
                           "fields": [{"key": "name", "label": "Your Name", "req": 1, "type": "text"}, {"key": "address", "label": "SOL Address", "req": 1, "type": "text"},
                                      {"key": "ban", "label": "Are you sure you are not a resident of a crypto-banned country?", "req": 1, "type": "text"}]}}
PAGES = [("getnum", "Get Number"), ("console", "Console"), ("summary", "Summary"), ("access", "Access List"), ("ranges", "Sender / Range"),
         ("finder", "Access Finder"), ("findings", "Access Findings"), ("profile", "Profile"), ("payments", "Payment"), ("api", "API Documentation card")]

_tok = {"v": None, "exp": 0}
_tl = threading.Lock()


def token():
    with _tl:
        if _tok["v"] and time.time() < _tok["exp"] - 120:
            return _tok["v"]
        if not DB_SECRET:
            raise RuntimeError("FIREBASE_SECRET is missing.")
        sc = ["https://www.googleapis.com/auth/firebase.database", "https://www.googleapis.com/auth/userinfo.email"]
        if DB_SECRET.lstrip().startswith("{"):
            info = json.loads(DB_SECRET)
            if info.get("private_key"):
                info["private_key"] = info["private_key"].replace("\\n", "\n")
            c = service_account.Credentials.from_service_account_info(info, scopes=sc)
        else:
            c = service_account.Credentials.from_service_account_file(DB_SECRET, scopes=sc)
        c.refresh(GReq())
        _tok["v"] = c.token
        _tok["exp"] = c.expiry.replace(tzinfo=timezone.utc).timestamp() if c.expiry else time.time() + 3000
        return _tok["v"]


def _url(path):
    if not DB_URL:
        raise RuntimeError("FIREBASE_DB_URL is missing.")
    return DB_URL + "/" + "/".join(x for x in (DB_PATH, path.strip("/")) if x) + ".json"


def db(path="", method="GET", value=None, params=None):
    q = {"access_token": token()}
    q.update(params or {})
    r = requests.request(method, _url(path), params=q, json=value, timeout=25)
    if not r.ok:
        app.logger.error("Firebase %s %s -> %s %s", method, path, r.status_code, r.text[:300])
    r.raise_for_status()
    return r.json() if r.content else None


def get(path, default=None, params=None):
    v = db(path, "GET", None, params)
    return default if v is None else v


def put(path, v): return db(path, "PUT", v)
def patch(path, v): return db(path, "PATCH", v)


def incr(path, delta, floor=None):
    for _ in range(6):
        r = requests.get(_url(path), params={"access_token": token()}, headers={"X-Firebase-ETag": "true"}, timeout=25)
        r.raise_for_status()
        try:
            cur = float(r.json() or 0)
        except (TypeError, ValueError):
            cur = 0.0
        new = round(cur + delta, 6)
        if floor is not None and new < floor:
            return None
        w = requests.put(_url(path), params={"access_token": token()}, json=new, headers={"if-match": r.headers.get("ETag", "")}, timeout=25)
        if w.status_code == 412:
            continue
        w.raise_for_status()
        return new
    raise RuntimeError("Database is busy, try again.")


def e(x): return html.escape("" if x is None else str(x), quote=True)
def safe(s): return re.sub(r"[.$#\[\]/]", "_", str(s))
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def flag(v): return str(v).lower() in ("1", "true", "on", "yes")
def ip(): return (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "?")
def hexc(v, d): return v if re.fullmatch(r"#[0-9a-fA-F]{6}", str(v or "")) else d


def money(x):
    try:
        x = float(x)
    except (TypeError, ValueError):
        x = 0.0
    return "$%.2f" % x if x == 0 or abs(x) >= 0.01 else "$%.4f" % x


def on_color(hx):
    r, g, b = [int(hx[i:i + 2], 16) for i in (1, 3, 5)]
    return "#1b2230" if 0.299 * r + 0.587 * g + 0.114 * b > 160 else "#ffffff"


def S():
    try:
        v = get("settings/site", {}) or {}
    except Exception:
        v = {}
    d = dict(DEFAULTS)
    d.update({k: x for k, x in v.items() if x is not None})
    return d


def csrf():
    if not session.get("_c"):
        session["_c"] = secrets.token_urlsafe(24)
    return session["_c"]


_fail = {}


def locked(k):
    t = _fail.get(k)
    if t and time.time() - t[1] > 600:
        _fail.pop(k, None)
        return False
    return bool(t and t[0] >= 5)


@app.after_request
def hdr(r):
    r.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin"})
    return r


@app.before_request
def _csrf_check():
    if request.method == "POST":
        x = request.form.get("_csrf", "")
        if not x or not secrets.compare_digest(x, session.get("_c", "")):
            return "Session expired. Reload the page and try again.", 400


def guard(fn):
    @wraps(fn)
    def inner(*a, **kw):
        if not session.get("admin"):
            return redirect("/login")
        return fn(*a, **kw)
    return inner


def note(m): session.setdefault("notes", []).append(m)


CSS = """
*{box-sizing:border-box}html{font-size:14px}:root{--bg:#f4f5f8;--card:#fff;--tx:#1b2230;--mut:#8591a3;--bd:#e7ebf1;--soft:#f6f7fa;--bad:#dc2626;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
[data-theme=dark]{--bg:#0f1218;--card:#171b23;--tx:#e8ecf3;--mut:#8b97a8;--bd:#262c38;--soft:#1d222b}
body{margin:0;background:var(--bg);color:var(--tx);font-family:"Plus Jakarta Sans",system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;line-height:1.45}a{color:inherit}
h1{font-size:23px;margin:0 0 4px}h2{font-size:15px;margin:0 0 12px}.mut,.tiny{color:var(--mut)}.tiny{font-size:11px}.mono{font-family:var(--mono)}.ac{color:var(--ac)}
.side{position:fixed;inset:0 auto 0 0;width:220px;background:var(--card);border-right:1px solid var(--bd);padding:16px 12px;overflow:auto;z-index:30}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:18px;padding:4px 6px 16px}.mark{display:inline-flex;align-items:center;justify-content:center;width:34px;height:34px;border-radius:10px;background:var(--ac);color:var(--on);font-weight:800}
.nav{display:block;padding:10px 12px;border-radius:12px;color:var(--mut);text-decoration:none;font-weight:600;margin:3px 0}.nav:hover{background:var(--soft);color:var(--tx)}.nav.on{background:var(--ac);color:var(--on)}
.main{margin-left:220px;padding:20px 24px 48px;max-width:1400px}.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:16px;padding:18px;margin-bottom:14px}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.grid .card{margin:0}
.lab{font-size:10px;font-weight:700;letter-spacing:.8px;color:var(--mut);text-transform:uppercase}.stat{font-size:23px;font-weight:800;margin-top:6px;font-family:var(--mono)}
input,select,textarea{width:100%;padding:10px 12px;border:1px solid var(--bd);background:var(--soft);color:var(--tx);border-radius:11px;font:inherit;margin:5px 0 12px}input[type=color]{padding:2px;height:42px}
input[type=checkbox]{width:auto;margin:0 6px 0 0;accent-color:var(--ac)}label{font-size:11px;font-weight:700;color:var(--mut);text-transform:uppercase;letter-spacing:.5px}
.btn{border:0;border-radius:11px;padding:10px 15px;background:var(--ac);color:var(--on);font:inherit;font-weight:700;cursor:pointer;text-decoration:none;display:inline-block}.btn.sec{background:var(--soft);color:var(--tx);border:1px solid var(--bd)}.btn.red{background:#ef4444;color:#fff}.btn.sm{padding:5px 10px;font-size:12px;border-radius:9px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.row>.f{flex:1;min-width:150px}.two{display:grid;grid-template-columns:1fr 1fr;gap:0 14px}
.pill{display:inline-block;padding:3px 9px;border-radius:99px;font-size:10px;font-weight:800;background:color-mix(in srgb,var(--ac) 14%,transparent);color:var(--ac)}.pill.off{background:#ef444422;color:#dc2626}.pill.ok{background:color-mix(in srgb,var(--ok) 15%,transparent);color:var(--ok)}
.flash{background:color-mix(in srgb,var(--ac) 10%,var(--card));border:1px solid color-mix(in srgb,var(--ac) 30%,transparent);padding:11px 14px;border-radius:12px;margin-bottom:12px;word-break:break-all}
.tw{overflow:auto}table{border-collapse:collapse;width:100%;min-width:680px}td,th{text-align:left;padding:11px 10px;border-bottom:1px solid var(--bd);vertical-align:top}th{font-size:10px;color:var(--mut);text-transform:uppercase;letter-spacing:.8px}
details{margin-top:6px}summary{cursor:pointer;font-weight:700;color:var(--ac)}.act{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}.act input{width:150px;margin:0}
.lg{display:flex;justify-content:center;align-items:center;min-height:100vh;padding:16px}.lgc{max-width:400px;width:100%}.sec-t{font-size:12px;font-weight:800;color:var(--ac);margin:18px 0 8px}
@media(max-width:800px){.side{position:static;width:auto;display:flex;flex-wrap:wrap;gap:4px;border-right:0;border-bottom:1px solid var(--bd)}.brand{width:100%}.main{margin-left:0;padding:14px 10px}.grid{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}}
"""


def head(title):
    s = S()
    ac, ok = hexc(s["accent"], "#ef4444"), hexc(s["ok_color"], "#16a34a")
    th = "dark" if s["theme"] == "dark" else "light"
    return ('<!doctype html><html lang="en" data-theme="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title>'
            '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap"><style>:root{--ac:%s;--on:%s;--ok:%s}</style><style>%s</style></head>') % (
        th, e(title + " | " + s["site_name"] + " Admin"), ac, on_color(ac), ok, CSS), s


def page(title, active, body, js=""):
    h, s = head(title)
    links = [("Dashboard", "/dashboard"), ("Users", "/users"), ("Withdrawals", "/withdrawals"), ("Gateways", "/gateways"), ("Payments", "/payments"), ("Settings", "/settings")]
    side = '<aside class="side"><div class="brand"><span class="mark">%s</span>%s</div>' % (e((s["site_name"] or "N")[:1].upper()), e(s["site_name"]))
    for lab, href in links:
        side += '<a class="nav%s" href="%s">%s</a>' % (" on" if active == lab else "", href, lab)
    side += '<form method="post" action="/logout"><input type="hidden" name="_csrf" value="%s"><button class="nav" style="border:0;background:none;width:100%%;text-align:left;font:inherit;font-weight:600;cursor:pointer">Logout</button></form></aside>' % csrf()
    fl = "".join('<div class="flash">%s</div>' % e(m) for m in session.pop("notes", []))
    return h + "<body>" + side + '<main class="main"><div class="top"><div><h1>%s</h1><span class="mut">%s Admin Control Center</span></div><span class="pill">ADMIN</span></div>%s%s</main><script>%s</script></body></html>' % (e(title), e(s["site_name"]), fl, body, js)


# ---------------------------------------------------------------- auth
@app.get("/health")
def health(): return jsonify(ok=True, service="nord-sms-admin")


@app.get("/")
def root(): return redirect("/dashboard")


@app.route("/login", methods=["GET", "POST"])
def login():
    err = ""
    if request.method == "POST":
        k = ip()
        if locked(k):
            err = "Too many failed attempts. Try again in 10 minutes."
        elif secrets.compare_digest(request.form.get("username", ""), ADMIN_USER) & secrets.compare_digest(request.form.get("password", ""), ADMIN_PASS):
            _fail.pop(k, None)
            session.clear()
            session["admin"] = True
            session.permanent = True
            csrf()
            return redirect("/dashboard")
        else:
            c = _fail.get(k, (0, 0))
            _fail[k] = (c[0] + 1, time.time())
            err = "Invalid credentials."
    h, s = head("Admin login")
    return h + '<body><div class="lg"><main class="card lgc"><h2>%s - Admin login</h2>%s<form method="post"><input type="hidden" name="_csrf" value="%s"><input name="username" placeholder="Username" required><input name="password" type="password" placeholder="Password" required><button class="btn" style="width:100%%">Sign in</button></form></main></div></body></html>' % (
        e(s["site_name"]), ('<div class="flash">%s</div>' % e(err)) if err else "", csrf())


@app.post("/logout")
def logout():
    session.clear()
    return redirect("/login")


# ---------------------------------------------------------------- dashboard
def all_withdrawals():
    out = []
    for uid, items in (get("withdrawals", {}) or {}).items():
        for wid, w in (items or {}).items():
            if isinstance(w, dict):
                out.append((uid, wid, w))
    return sorted(out, key=lambda t: t[2].get("created_at", 0), reverse=True)


@app.get("/dashboard")
@guard
def dashboard():
    users = get("users", {}) or {}
    wds = all_withdrawals()
    act = sum(1 for u in users.values() if isinstance(u, dict) and u.get("status", "active") == "active")
    bal = sum(float(u.get("balance", 0) or 0) for u in users.values() if isinstance(u, dict))
    pend = [w for _, _, w in wds if w.get("status") == "pending"]
    paid = sum(float(w.get("amount", 0)) for _, _, w in wds if w.get("status") == "approved")
    s = S()
    body = ('<section class="grid"><div class="card"><div class="lab">Total users</div><div class="stat">%d</div></div><div class="card"><div class="lab">Active users</div><div class="stat">%d</div></div>'
            '<div class="card"><div class="lab">User balances</div><div class="stat">%s</div></div><div class="card"><div class="lab">Pending withdrawals</div><div class="stat">%d</div><div class="tiny">%s waiting</div></div></section>'
            '<section class="card" style="margin-top:14px"><div class="lab">Total paid out</div><div class="stat">%s</div></section>'
            '<section class="card"><h2>Quick actions</h2><div class="row"><a class="btn" href="/users">Create or manage users</a><a class="btn sec" href="/withdrawals">Review withdrawals</a><a class="btn sec" href="/settings">Customize site</a></div></section>'
            '<section class="card"><h2>Status</h2><p>Maintenance mode: <span class="pill %s">%s</span></p><p>User panel URL: <span class="mono">%s</span></p></section>') % (
        len(users), act, money(bal), len(pend), money(sum(float(w.get("amount", 0)) for w in pend)), money(paid),
        "off" if flag(s["maintenance"]) else "ok", "ON" if flag(s["maintenance"]) else "OFF", e(USER_URL or "Set USER_PUBLIC_BASE_URL"))
    return page("Dashboard", "Dashboard", body)


# ---------------------------------------------------------------- users
def log_ledger(uid, uname, amt, text):
    put("ledger/%d_%s" % (int(time.time() * 1000), secrets.token_hex(2)), {"uid": uid, "username": uname, "amount": amt, "note": text[:200], "created_at": int(time.time())})


@app.route("/users", methods=["GET", "POST"])
@guard
def users():
    if request.method == "POST":
        un, pw = request.form.get("username", "").strip(), request.form.get("password", "")
        em, nm, ph = request.form.get("email", "").strip().lower(), request.form.get("name", "").strip(), request.form.get("phone", "").strip()[:20]
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", un) or len(pw) < 8 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", em) or not nm:
            note("Enter a valid email, name, username (3-32 safe characters) and a password of at least 8 characters.")
        else:
            uid = safe(un.lower())
            allu = get("users", {}) or {}
            if uid in allu:
                note("Username already exists.")
            elif any(isinstance(x, dict) and str(x.get("email", "")).lower() == em for x in allu.values()):
                note("Email address is already registered.")
            else:
                try:
                    bal = max(0.0, float(request.form.get("balance") or 0))
                except ValueError:
                    bal = 0.0
                key = "nord_" + secrets.token_urlsafe(32)
                en = flag(S()["api_default"])
                first, _, last = nm.partition(" ")
                put("users/" + uid, {"username": un, "email": em, "name": nm, "first_name": first, "last_name": last, "phone": ph, "password_hash": generate_password_hash(pw),
                                     "api_key": key, "api_key_hash": sha(key), "api_enabled": en, "status": "active", "balance": bal, "lifetime_earning": 0, "created_at": int(time.time()), "role": "user"})
                put("api_keys/" + sha(key), uid)
                put("email_index/" + safe(em), uid)
                note("User created. API key (shown once): %s%s" % (key, "" if en else "  - API access is OFF until you enable it."))
        return redirect("/users")
    allu = get("users", {}) or {}
    rows = ""
    for uid, u in sorted(allu.items()):
        if not isinstance(u, dict):
            continue
        st = u.get("status", "active")
        en = u.get("api_enabled")
        en = flag(en) if en is not None else bool(u.get("api_key_hash"))
        tok = '<input type="hidden" name="_csrf" value="%s">' % csrf()
        a = lambda act, label, cls="sec", extra="", conf="": '<form method="post" action="/users/%s/action" class="act">%s<input type="hidden" name="action" value="%s">%s<button class="btn sm %s"%s>%s</button></form>' % (
            e(uid), tok, act, extra, cls, (' onclick="return confirm(\'%s\')"' % conf) if conf else "", label)
        rows += ('<tr><td><b>%s</b><div class="tiny">%s</div><div class="tiny">%s</div></td><td>%s<div class="tiny">%s</div></td><td class="mono">%s</td><td><span class="pill %s">%s</span><br><span class="pill %s" style="margin-top:4px">API %s</span></td>'
                 '<td><details><summary>Manage</summary>%s%s%s'
                 '<form method="post" action="/users/%s/action" class="act">%s<input type="hidden" name="action" value="balance"><input name="amount" type="number" step="0.0001" placeholder="+10 or -5" required><input name="note" placeholder="Note"><button class="btn sm">Adjust balance</button></form>'
                 '<form method="post" action="/users/%s/action" class="act">%s<input type="hidden" name="action" value="passwd"><input name="password" type="password" minlength="8" placeholder="New password" required><button class="btn sm sec">Set password</button></form>'
                 '<form method="post" action="/users/%s/action" class="act">%s<input type="hidden" name="action" value="phone"><input name="phone" value="%s" placeholder="Phone"><button class="btn sm sec">Save phone</button></form>%s</details></td></tr>') % (
            e(u.get("username", uid)), e(uid), e(u.get("name", "")), e(u.get("email", "")), e(u.get("phone", "")), money(u.get("balance", 0)), "off" if st != "active" else "ok", e(st), "ok" if en else "off", "ON" if en else "OFF",
            a("toggle", "Activate" if st != "active" else "Suspend"), a("api_toggle", "Disable API" if en else "Enable API"), a("key", "Reset API key", "sec", "", "Reset this user API key?"),
            e(uid), tok, e(uid), tok, e(uid), tok, e(u.get("phone", "")), a("delete", "Delete user", "red", "", "Delete this user permanently?"))
    body = ('<section class="card"><h2>Create user</h2><form method="post"><input type="hidden" name="_csrf" value="%s"><div class="two"><div><label>Email</label><input name="email" type="email" required></div><div><label>Full name</label><input name="name" required></div>'
            '<div><label>Username</label><input name="username" minlength="3" maxlength="32" required></div><div><label>Password (8+)</label><input name="password" type="password" minlength="8" required></div>'
            '<div><label>Phone</label><input name="phone"></div><div><label>Starting balance</label><input name="balance" type="number" step="0.0001" min="0" value="0"></div></div><button class="btn">Create user</button></form></section>'
            '<section class="card"><h2>Users (%d)</h2><div class="tw"><table><tr><th>User</th><th>Contact</th><th>Balance</th><th>Status</th><th>Actions</th></tr>%s</table></div></section>') % (csrf(), len(allu), rows or '<tr><td colspan="5">No users yet.</td></tr>')
    return page("User Management", "Users", body)


@app.post("/users/<uid>/action")
@guard
def user_action(uid):
    u = get("users/" + uid)
    if not isinstance(u, dict):
        note("User not found.")
        return redirect("/users")
    act = request.form.get("action")
    if act == "toggle":
        patch("users/" + uid, {"status": "suspended" if u.get("status", "active") == "active" else "active"})
        note("Status updated.")
    elif act == "api_toggle":
        en = u.get("api_enabled")
        en = flag(en) if en is not None else bool(u.get("api_key_hash"))
        patch("users/" + uid, {"api_enabled": not en})
        note("API access %s." % ("disabled" if en else "enabled"))
    elif act == "key":
        if u.get("api_key_hash"):
            db("api_keys/" + u["api_key_hash"], "DELETE")
        key = "nord_" + secrets.token_urlsafe(32)
        patch("users/" + uid, {"api_key": key, "api_key_hash": sha(key), "api_key_created": int(time.time())})
        put("api_keys/" + sha(key), uid)
        note("New API key (shown once): " + key)
    elif act == "passwd":
        pw = request.form.get("password", "")
        if len(pw) < 8:
            note("Password must be at least 8 characters.")
        else:
            patch("users/" + uid, {"password_hash": generate_password_hash(pw)})
            note("Password updated.")
    elif act == "phone":
        patch("users/" + uid, {"phone": request.form.get("phone", "").strip()[:20]})
        note("Phone saved.")
    elif act == "balance":
        try:
            amt = round(float(request.form.get("amount", "0")), 6)
        except ValueError:
            amt = 0
        if not amt:
            note("Enter a non-zero amount.")
        elif incr("users/%s/balance" % uid, amt, floor=0) is None:
            note("Balance cannot go below zero.")
        else:
            log_ledger(uid, u.get("username", uid), amt, request.form.get("note", "") or "Admin adjustment")
            note("Balance adjusted by %s." % money(amt))
    elif act == "delete":
        if u.get("api_key_hash"):
            db("api_keys/" + u["api_key_hash"], "DELETE")
        if u.get("email"):
            db("email_index/" + safe(str(u["email"]).lower()), "DELETE")
        db("users/" + uid, "DELETE")
        note("User deleted.")
    return redirect("/users")


# ---------------------------------------------------------------- withdrawals
@app.get("/withdrawals")
@guard
def withdrawals():
    rows = ""
    for uid, wid, w in sorted(all_withdrawals(), key=lambda t: (t[2].get("status") != "pending", -t[2].get("created_at", 0))):
        stt = w.get("status", "pending")
        det = "".join("<div class=\"tiny\"><b>%s:</b> %s</div>" % (e(k), e(v)) for k, v in (w.get("values") or {}).items())
        act = ""
        if stt == "pending":
            tok = '<input type="hidden" name="_csrf" value="%s">' % csrf()
            act = ('<form method="post" action="/withdrawals/%s/%s/approve" class="act">%s<input name="txid" placeholder="TX ID" required><button class="btn sm">Approve</button></form>'
                   '<form method="post" action="/withdrawals/%s/%s/reject" class="act" onsubmit="return confirm(\'Reject and refund?\')">%s<input name="reason" placeholder="Reason"><button class="btn sm red">Reject and refund</button></form>') % (e(uid), e(wid), tok, e(uid), e(wid), tok)
        rows += '<tr><td class="tiny">%s</td><td><b>%s</b><div class="tiny">%s</div></td><td>%s%s</td><td class="mono">%s</td><td><span class="pill %s">%s</span><div class="tiny mono">%s</div></td><td>%s</td></tr>' % (
            datetime.fromtimestamp(w.get("created_at", 0), timezone.utc).strftime("%Y-%m-%d %H:%M"), e(w.get("username", uid)), e(uid), e(w.get("gateway_name")), det, money(w.get("amount", 0)),
            "ok" if stt == "approved" else ("off" if stt == "rejected" else ""), e(stt), e(w.get("txid") or w.get("reason", "")), act)
    body = '<section class="card"><div class="tw"><table><tr><th>Date (UTC)</th><th>User</th><th>Method and details</th><th>Amount</th><th>Status</th><th>Action</th></tr>%s</table></div></section>' % (rows or '<tr><td colspan="6">No withdrawal requests.</td></tr>')
    return page("Withdrawals", "Withdrawals", body)


@app.post("/withdrawals/<uid>/<wid>/<act>")
@guard
def withdrawal_action(uid, wid, act):
    p = "withdrawals/%s/%s" % (safe(uid), safe(wid))
    w = get(p)
    if not isinstance(w, dict) or w.get("status") != "pending":
        note("This request was already processed.")
    elif act == "approve":
        patch(p, {"status": "approved", "txid": request.form.get("txid", "").strip()[:120], "processed_at": int(time.time())})
        note("Withdrawal approved.")
    elif act == "reject":
        patch(p, {"status": "rejected", "reason": request.form.get("reason", "").strip()[:200], "processed_at": int(time.time())})
        incr("users/%s/balance" % safe(uid), float(w.get("amount", 0)))
        note("Withdrawal rejected and the amount was refunded.")
    return redirect("/withdrawals")


# ---------------------------------------------------------------- gateways
def parse_fields(text):
    out = []
    for line in text.splitlines():
        p = [x.strip() for x in line.split("|")]
        if len(p) >= 2 and re.fullmatch(r"[a-z0-9_]{1,30}", p[0]):
            out.append({"key": p[0], "label": p[1][:120], "req": 0 if len(p) > 2 and p[2] == "0" else 1, "type": "yesno" if len(p) > 3 and p[3] == "yesno" else "text"})
    return out


@app.route("/gateways", methods=["GET", "POST"])
@guard
def gateways():
    if request.method == "POST":
        gid = safe(request.form.get("id", "").strip().lower())
        fields = parse_fields(request.form.get("fields", ""))
        try:
            mn, mx = float(request.form.get("min", "0")), float(request.form.get("max", "0"))
        except ValueError:
            mn = mx = 0
        if not re.fullmatch(r"[a-z0-9_]{2,30}", gid) or not request.form.get("name", "").strip() or not fields or mx < mn:
            note("Enter an ID (letters, numbers, underscore), a name, at least one field line and a valid min/max.")
        else:
            put("gateways/" + gid, {"name": request.form["name"].strip()[:60], "desc": request.form.get("desc", "").strip()[:200], "min": mn, "max": mx, "enabled": 1 if request.form.get("enabled") else 0, "fields": fields})
            note("Gateway saved.")
        return redirect("/gateways")
    gws = get("gateways", {}) or DEFAULT_GW
    rows = ""
    for gid, g in gws.items():
        ft = "\n".join("%s|%s|%d|%s" % (f["key"], f["label"], 1 if f.get("req") else 0, f.get("type", "text")) for f in g.get("fields", []))
        rows += ('<section class="card"><div class="row" style="justify-content:space-between"><b>%s <span class="tiny mono">%s</span></b><span class="pill %s">%s</span></div>'
                 '<form method="post"><input type="hidden" name="_csrf" value="%s"><input type="hidden" name="id" value="%s"><div class="two"><div><label>Name</label><input name="name" value="%s" required></div><div><label>Description</label><input name="desc" value="%s"></div>'
                 '<div><label>Min ($)</label><input name="min" type="number" step="0.01" value="%s"></div><div><label>Max ($)</label><input name="max" type="number" step="0.01" value="%s"></div></div>'
                 '<label>Fields (one per line: key|Label|required 1/0|type text/yesno)</label><textarea name="fields" rows="4" class="mono">%s</textarea>'
                 '<p><label><input type="checkbox" name="enabled"%s> Enabled</label></p><button class="btn">Save gateway</button></form>'
                 '<form method="post" action="/gateways/%s/delete" onsubmit="return confirm(\'Delete this gateway?\')" style="margin-top:8px"><input type="hidden" name="_csrf" value="%s"><button class="btn sm red">Delete</button></form></section>') % (
            e(g.get("name")), e(gid), "ok" if flag(g.get("enabled", 1)) else "off", "ENABLED" if flag(g.get("enabled", 1)) else "DISABLED", csrf(), e(gid), e(g.get("name")), e(g.get("desc", "")),
            e(g.get("min", 0)), e(g.get("max", 0)), e(ft), " checked" if flag(g.get("enabled", 1)) else "", e(gid), csrf())
    body = ('%s<section class="card"><h2>Add gateway</h2><form method="post"><input type="hidden" name="_csrf" value="%s"><div class="two"><div><label>ID (e.g. bkash)</label><input name="id" required></div><div><label>Name</label><input name="name" required></div>'
            '<div><label>Description</label><input name="desc"></div><div></div><div><label>Min ($)</label><input name="min" type="number" step="0.01" value="1"></div><div><label>Max ($)</label><input name="max" type="number" step="0.01" value="100"></div></div>'
            '<label>Fields (one per line: key|Label|required 1/0|type text/yesno)</label><textarea name="fields" rows="4" class="mono">name|Your Name|1|text\nnumber|Account Number|1|text</textarea>'
            '<p><label><input type="checkbox" name="enabled" checked> Enabled</label></p><button class="btn">Add gateway</button></form></section>') % (rows, csrf())
    return page("Gateways", "Gateways", body)


@app.post("/gateways/<gid>/delete")
@guard
def gateway_delete(gid):
    db("gateways/" + safe(gid), "DELETE")
    note("Gateway deleted. Saved user addresses for it stay in the database but can no longer be used.")
    return redirect("/gateways")


# ---------------------------------------------------------------- ledger
@app.get("/payments")
@guard
def payments():
    led = get("ledger", {}, {"orderBy": '"$key"', "limitToLast": 100}) or {}
    rows = "".join('<tr><td class="tiny">%s</td><td>%s</td><td class="mono">%s</td><td>%s</td></tr>' % (
        datetime.fromtimestamp(v.get("created_at", 0), timezone.utc).strftime("%Y-%m-%d %H:%M"), e(v.get("username")), ("%+.4f" % float(v.get("amount", 0))), e(v.get("note", ""))) for _, v in sorted(led.items(), reverse=True) if isinstance(v, dict))
    return page("Payments", "Payments", '<section class="card"><h2>Recent balance adjustments</h2><div class="tw"><table><tr><th>Date (UTC)</th><th>User</th><th>Amount ($)</th><th>Note</th></tr>%s</table></div><p class="tiny">Adjustments made from the Users page are recorded here. Withdrawals are handled on the Withdrawals page.</p></section>' % (rows or '<tr><td colspan="4">No adjustments yet.</td></tr>'))


# ---------------------------------------------------------------- settings (full customization)
TEXT_KEYS = ("site_name", "badge_text", "tagline", "welcome_title", "welcome_sub", "announce_title", "announce_text", "telegram", "access_msg", "maint_msg", "dev_title", "dev_text", "forgot_msg", "passkey_msg")


def numstr(v, lo, hi, d):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return str(d)
    return str(min(hi, max(lo, x)))


@app.route("/settings", methods=["GET", "POST"])
@guard
def settings():
    if request.method == "POST":
        f = request.form
        d = {k: f.get(k, "").strip()[:600] for k in TEXT_KEYS}
        d["site_name"] = d["site_name"] or "NORD SMS"
        d["accent"], d["ok_color"] = hexc(f.get("accent"), "#ef4444"), hexc(f.get("ok_color"), "#16a34a")
        d["theme"] = "dark" if f.get("theme") == "dark" else "light"
        d["access_mode"] = "open" if f.get("access_mode") == "open" else "coming_soon"
        d["maintenance"] = "1" if f.get("maintenance") else "0"
        d["api_default"] = "1" if f.get("api_default") else "0"
        d["bdt_rate"], d["otp_rate"] = numstr(f.get("bdt_rate"), 0, 100000, 100), numstr(f.get("otp_rate"), 0, 1000, 0.02)
        d["timeout_min"], d["tz"] = numstr(f.get("timeout_min"), 1, 120, 10), numstr(f.get("tz"), -12, 14, 6)
        d["api_limit"], d["wd_step"] = numstr(f.get("api_limit"), 1, 6000, 60), numstr(f.get("wd_step"), 0.01, 1000, 0.5)
        d["hidden"] = ",".join(k for k, _ in PAGES if not f.get("show_" + k))
        lg = f.get("logo", "")
        if f.get("remove_logo"):
            d["logo"] = ""
        elif lg:
            if re.fullmatch(r"data:image/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+", lg) and len(lg) < 400000:
                d["logo"] = lg
            else:
                note("Logo was not saved: use a PNG, JPG, WEBP or GIF under 250 KB.")
        patch("settings/site", d)
        note("Settings saved. Changes appear on the user panel within about 20 seconds.")
        return redirect("/settings")
    s = S()
    inp = lambda k, lab, t="text", extra="": '<div><label>%s</label><input name="%s" type="%s" value="%s" %s></div>' % (lab, k, t, e(s[k]), extra)
    ta = lambda k, lab: '<div><label>%s</label><textarea name="%s" rows="3">%s</textarea></div>' % (lab, k, e(s[k]))
    hidden = {x for x in str(s["hidden"]).split(",") if x}
    pages = "".join('<label style="display:block;margin:6px 0;text-transform:none;font-size:13px;font-weight:500"><input type="checkbox" name="show_%s"%s> %s</label>' % (k, "" if k in hidden else " checked", lab) for k, lab in PAGES)
    lg = ('<img src="%s" alt="" style="height:44px;border-radius:9px;margin:6px 0">' % e(s["logo"])) if s["logo"] else '<div class="tiny">No logo uploaded (the first letter of the site name is shown).</div>'
    body = ('<form method="post"><input type="hidden" name="_csrf" value="%s">'
            '<section class="card"><div class="sec-t" style="margin-top:0">BRANDING AND COLORS</div><div class="two">%s%s%s'
            '<div><label>Theme (default for new visitors)</label><select name="theme"><option value="light"%s>Light</option><option value="dark"%s>Dark</option></select></div>'
            '<div><label>Accent color (buttons, menu, charts)</label><input type="color" name="accent" value="%s"></div><div><label>Success color (OTP success badges)</label><input type="color" name="ok_color" value="%s"></div></div>'
            '<label>Logo</label>%s<input type="file" id="lf" accept="image/png,image/jpeg,image/webp,image/gif"><input type="hidden" name="logo" id="lv"><label style="text-transform:none"><input type="checkbox" name="remove_logo"> Remove current logo</label></section>'
            '<section class="card"><div class="sec-t" style="margin-top:0">LOGIN AND DASHBOARD TEXT</div><div class="two">%s%s</div><div class="two">%s%s</div>%s</section>'
            '<section class="card"><div class="sec-t" style="margin-top:0">EARNINGS AND LIMITS</div><div class="two">%s%s%s%s%s%s</div>'
            '<label style="text-transform:none;font-size:13px;font-weight:500"><input type="checkbox" name="api_default"%s> New users get API access enabled by default</label></section>'
            '<section class="card"><div class="sec-t" style="margin-top:0">PAGES</div><p class="tiny">Untick a page to hide it from every user.</p>%s<label style="margin-top:12px">Access List page</label><select name="access_mode"><option value="coming_soon"%s>Coming soon popup</option><option value="open"%s>Open (show list)</option></select>%s</section>'
            '<section class="card"><div class="sec-t" style="margin-top:0">MESSAGES</div><div class="two">%s%s%s%s</div></section>'
            '<section class="card"><div class="sec-t" style="margin-top:0">MAINTENANCE</div><label style="text-transform:none;font-size:13px;font-weight:500"><input type="checkbox" name="maintenance"%s> Turn on maintenance mode (users and API are blocked)</label>%s</section>'
            '<button class="btn">Save settings</button></form>') % (
        csrf(), inp("site_name", "Site name", "text", "required"), inp("badge_text", 'Badge text (the "by ..." badge)'), inp("tagline", "Tagline"), " selected" if s["theme"] != "dark" else "", " selected" if s["theme"] == "dark" else "",
        hexc(s["accent"], "#ef4444"), hexc(s["ok_color"], "#16a34a"), lg,
        inp("welcome_title", "Login title"), inp("welcome_sub", "Login subtitle"), inp("announce_title", "Announcement title"), inp("telegram", "Telegram channel or link"), ta("announce_text", "Announcement text"),
        inp("otp_rate", "Earning per successful OTP ($)", "number", 'step="0.0001" min="0"'), inp("bdt_rate", "Dollar to BDT rate", "number", 'step="0.01" min="0"'), inp("timeout_min", "Number timeout (minutes)", "number", 'min="1"'),
        inp("tz", "Time zone offset (hours from UTC)", "number", 'step="0.5"'), inp("api_limit", "API requests per minute per user", "number", 'min="1"'), inp("wd_step", "Withdraw step ($)", "number", 'step="0.01" min="0.01"'),
        " checked" if flag(s["api_default"]) else "", pages, " selected" if s["access_mode"] != "open" else "", " selected" if s["access_mode"] == "open" else "", ta("access_msg", "Coming soon message"),
        inp("dev_title", "Developer card title"), ta("dev_text", "Developer card text"), ta("forgot_msg", "Forgot password message"), ta("passkey_msg", "Passkey button message"),
        " checked" if flag(s["maintenance"]) else "", ta("maint_msg", "Maintenance message"))
    js = ("document.getElementById('lf').onchange=function(){var f=this.files[0];if(!f)return;if(f.size>250000){alert('Logo must be under 250 KB');this.value='';return}"
          "var r=new FileReader();r.onload=function(){document.getElementById('lv').value=r.result};r.readAsDataURL(f)};")
    return page("Site Settings", "Settings", body, js)


@app.errorhandler(Exception)
def errors(ex):
    from werkzeug.exceptions import HTTPException
    if isinstance(ex, HTTPException):
        return ex
    app.logger.exception("Admin error")
    return "Server error. Check the Render logs.", 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)
