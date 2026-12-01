import os
import json
import time
import hashlib
import uuid
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
import firebase_admin
from firebase_admin import credentials, db

# ================= CONFIGURATION =================
FIREBASE_JSON_STR = os.environ.get("FIREBASE_JSON")
FIREBASE_DB_URL = os.environ.get("FIREBASE_DB_URL")

try:
    if FIREBASE_JSON_STR and not firebase_admin._apps:
        cred_dict = json.loads(FIREBASE_JSON_STR)
        cred = credentials.Certificate(cred_dict)
        firebase_admin.initialize_app(cred, {'databaseURL': FIREBASE_DB_URL})
except Exception as e:
    print(f"🔥 FIREBASE INIT ERROR: {e}")

app = FastAPI()

# NORD SMS Default Admin Credentials
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@nordsms.com")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "mithun1@")

# ================= UTILS =================
def hash_pw(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

def get_setting(key: str, default=None):
    try:
        val = db.reference(f"settings/{key}").get()
        return val if val is not None else default
    except Exception:
        return default

def set_setting(key: str, val):
    db.reference(f"settings/{key}").set(val)

def get_user_by_api_key(api_key: str):
    try:
        users = db.reference("users").order_by_child("api_key").equal_to(api_key).get()
        return list(users.values())[0] if users else None
    except Exception:
        return None

BASE_CSS = """
<style>
    body { font-family: 'Inter', sans-serif; background: #f3f4f6; margin: 0; display: flex; }
    .sidebar { width: 250px; background: #fff; height: 100vh; padding: 20px; border-right: 1px solid #e5e7eb; position: fixed; }
    .sidebar h2 { font-size: 20px; font-weight: 800; color: #111827; margin-bottom: 30px; display: flex; align-items: center; }
    .sidebar h2 span { color: #10b981; margin-right: 8px; }
    .nav-item { display: block; padding: 10px 15px; border-radius: 8px; color: #4b5563; text-decoration: none; margin-bottom: 5px; font-weight: 500; }
    .nav-item.active { background: #10b981; color: #fff; }
    .nav-item:hover { background: #f3f4f6; }
    .nav-item.active:hover { background: #10b981; }
    .main-content { margin-left: 250px; padding: 30px; width: calc(100% - 250px); }
    .card { background: #fff; border-radius: 12px; padding: 20px; border: 1px solid #e5e7eb; margin-bottom: 20px; }
    .card h3 { margin-top: 0; font-size: 18px; color: #111827; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 20px; }
    .stat-value { font-size: 24px; font-weight: 700; color: #111827; margin: 10px 0; }
    .stat-label { font-size: 13px; color: #6b7280; text-transform: uppercase; }
    .btn { background: #10b981; color: #fff; border: none; padding: 10px 20px; border-radius: 8px; cursor: pointer; text-decoration: none; display: inline-block; }
    .btn:hover { background: #059669; }
    .input { width: 100%; padding: 10px; border: 1px solid #d1d5db; border-radius: 8px; margin-bottom: 10px; box-sizing: border-box; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 12px; border-bottom: 1px solid #e5e7eb; font-size: 14px; }
    th { color: #6b7280; font-weight: 600; }
    .badge { padding: 4px 8px; border-radius: 20px; font-size: 12px; font-weight: 600; }
    .badge-success { background: #d1fae5; color: #065f46; }
    .badge-warning { background: #fef3c7; color: #92400e; }
    .error-box { background: #fee2e2; color: #991b1b; padding: 15px; border-radius: 8px; border: 1px solid #f87171; margin-bottom: 20px; font-family: monospace; }
</style>
"""

def layout(content: str, active: str):
    nav = f"""
        <a href="/" class="nav-item {'active' if active=='dash' else ''}">Dashboard</a>
        <a href="/users" class="nav-item {'active' if active=='users' else ''}">Manage Users</a>
        <a href="/settings" class="nav-item {'active' if active=='settings' else ''}">Settings & API</a>
        <a href="/withdrawals" class="nav-item {'active' if active=='wds' else ''}">Withdrawals</a>
        <a href="/logout" class="nav-item" style="color: #ef4444; margin-top: 20px;">Logout</a>
    """
    return f"""<!DOCTYPE html><html><head><title>Admin - NORD SMS</title><meta name="viewport" content="width=device-width, initial-scale=1">{BASE_CSS}</head>
    <body><div class="sidebar"><h2><span>N</span> NORD SMS.</h2>{nav}</div>
    <div class="main-content">{content}</div></body></html>"""

def check_admin(request: Request):
    if request.cookies.get("admin_session") != "authenticated":
        raise HTTPException(status_code=302, headers={"Location": "/login"})

# ================= ROUTES =================
@app.get("/health")
async def health_check():
    return {"status": "ok"}

@app.get("/login", response_class=HTMLResponse)
async def login_page():
    return f"<html><head>{BASE_CSS}</head><body style='display:flex;justify-content:center;align-items:center;height:100vh;'><div class='card' style='width:350px;'><h3>Admin Login</h3><form method='POST' action='/login'><input type='email' name='email' class='input' placeholder='Email' required><input type='password' name='password' class='input' placeholder='Password' required><button type='submit' class='btn' style='width:100%;'>Sign In</button></form></div></body></html>"

@app.post("/login")
async def login_post(email: str = Form(...), password: str = Form(...)):
    if email == ADMIN_EMAIL and password == ADMIN_PASS:
        res = RedirectResponse(url="/", status_code=302)
        res.set_cookie("admin_session", "authenticated")
        return res
    return RedirectResponse(url="/login?error=1", status_code=302)

@app.get("/logout")
async def logout():
    res = RedirectResponse(url="/login", status_code=302)
    res.delete_cookie("admin_session")
    return res

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    try: check_admin(request)
    except HTTPException as e: return RedirectResponse(url="/login")
    
    try:
        users = db.reference("users").get() or {}
        # Using order_by_child, this works now because you added .indexOn in Firebase Rules
        pending_wd = db.reference("withdrawals").order_by_child("status").equal_to("pending").get() or {}
        
        content = f"""
        <h1>Admin Dashboard</h1>
        <div class="grid">
            <div class="card"><div class="stat-label">Total Users</div><div class="stat-value">{len(users)}</div></div>
            <div class="card"><div class="stat-label">Pending Withdrawals</div><div class="stat-value">{len(pending_wd)}</div></div>
        </div>"""
    except Exception as e:
        content = f"<h1>Admin Dashboard</h1><div class='error-box'><strong>Firebase Error:</strong><br><br>{str(e)}</div>"
    return layout(content, "dash")

@app.get("/users", response_class=HTMLResponse)
async def users_page(request: Request):
    try: check_admin(request)
    except HTTPException as e: return RedirectResponse(url="/login")
    
    try:
        users = db.reference("users").get() or {}
        rows = ""
        for u in users.values():
            rows += f"<tr><td>{u.get('email', '-')}</td><td><code>{u.get('api_key', '-')}</code></td><td>${u.get('balance', 0.0):.2f}</td><td><span class='badge badge-success'>{u.get('status', 'active')}</span></td></tr>"
        
        content = f"""
        <h1>Manage Users</h1>
        <div class="card">
            <h3>Create New User</h3>
            <form method="POST" action="/users/create">
                <div class="grid">
                    <input type="email" name="email" class="input" placeholder="Email" required>
                    <input type="text" name="password" class="input" placeholder="Password" required>
                    <input type="text" name="api_key" class="input" placeholder="User API Key" required>
                </div>
                <button type="submit" class="btn">Create User</button>
            </form>
        </div>
        <div class="card">
            <table><tr><th>Email</th><th>API Key</th><th>Balance</th><th>Status</th></tr>{rows}</table>
        </div>"""
    except Exception as e:
        content = f"<h1>Manage Users</h1><div class='error-box'><strong>Firebase Error:</strong><br><br>{str(e)}</div>"
    return layout(content, "users")

@app.post("/users/create")
async def create_user(email: str = Form(...), password: str = Form(...), api_key: str = Form(...)):
    if get_user_by_api_key(api_key):
        return RedirectResponse(url="/users?error=exists", status_code=302)
    try:
        uid = str(uuid.uuid4())[:8]
        db.reference(f"users/{uid}").set({"email": email, "password": hash_pw(password), "api_key": api_key, "balance": 0.0, "status": "active", "joined": time.time()})
    except Exception as e:
        print(f"Create user failed: {e}")
    return RedirectResponse(url="/users", status_code=302)

@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    try: check_admin(request)
    except HTTPException as e: return RedirectResponse(url="/login")
    
    content = f"""
    <h1>Master API Settings</h1>
    <div class="card">
        <form method="POST" action="/settings">
            <label>Master API URL</label>
            <input type="text" name="master_url" class="input" value="{get_setting('master_api_url', '')}">
            <label>Master API Key</label>
            <input type="text" name="master_key" class="input" value="{get_setting('master_api_key', '')}">
            <button type="submit" class="btn">Save</button>
        </form>
    </div>"""
    return layout(content, "settings")

@app.post("/settings")
async def settings_post(master_url: str = Form(...), master_key: str = Form(...)):
    try:
        set_setting("master_api_url", master_url)
        set_setting("master_api_key", master_key)
    except Exception as e:
        print(f"Settings save failed: {e}")
    return RedirectResponse(url="/settings", status_code=302)

@app.get("/withdrawals", response_class=HTMLResponse)
async def withdrawals_page(request: Request):
    try: check_admin(request)
    except HTTPException as e: return RedirectResponse(url="/login")
    
    try:
        wds = db.reference("withdrawals").get() or {}
        rows = ""
        for wid, w in wds.items():
            st_class = "badge-warning" if w.get('status') == 'pending' else "badge-success"
            act = f"<a href='/withdrawals/approve/{wid}' class='btn' style='padding:5px 10px;'>Approve</a>" if w.get('status') == 'pending' else "Done"
            rows += f"<tr><td>{w.get('email', '-')}</td><td>${w.get('amount', 0):.2f}</td><td>{w.get('wallet', '-')}</td><td><span class='badge {st_class}'>{w.get('status', '-')}</span></td><td>{act}</td></tr>"
            
        content = f"<h1>Withdrawals</h1><div class='card'><table><tr><th>User</th><th>Amount</th><th>Wallet</th><th>Status</th><th>Action</th></tr>{rows}</table></div>"
    except Exception as e:
        content = f"<h1>Withdrawals</h1><div class='error-box'><strong>Firebase Error:</strong><br><br>{str(e)}</div>"
    return layout(content, "wds")

@app.get("/withdrawals/approve/{wid}")
async def approve_wd(wid: str):
    try:
        db.reference(f"withdrawals/{wid}/status").set("paid")
    except Exception:
        pass
    return RedirectResponse(url="/withdrawals", status_code=302)
