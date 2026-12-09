r"""
HEXA BOX v6.2 — Per-Inbox API Keys + Live Log + .com domain
Run:  pip install -r requirements.txt
      py .\Te.py
Open: http://127.0.0.1:5000

Environment variables:
  SECRET_KEY      (auto-generated in .secret if missing)
  ADMIN_USERNAME  (default: admin)
  ADMIN_PASSWORD  (default: hexabox-admin-change-me)
  LOCAL_DOMAIN    (default: hexabox.com)
  DATABASE_PATH   (default: ./hexabox.db)
  PORT            (default: 5000, Render sets automatically)
"""
import os, re, time, threading, sqlite3, hashlib, secrets, hmac, json
from pathlib import Path
from contextlib import contextmanager
from functools import wraps
import platform

from flask import (
    Flask, session, request, redirect, url_for, jsonify, abort,
    render_template_string, flash, make_response
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False

# ------------------------------------------------------------------
# CONFIG
# ------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent

# Domain shown in generated emails (configurable)
LOCAL_DOMAIN = os.environ.get("LOCAL_DOMAIN", "hexabox.com")

# Database path (Render disk = persistent)
DB_PATH = Path(os.environ.get("DATABASE_PATH", str(BASE_DIR / "hexabox.db")))

# Secret file (stable across restarts)
SECRET_FILE = Path(os.environ.get("SECRET_FILE", str(BASE_DIR / ".secret")))

MESSAGE_TTL   = int(os.environ.get("MESSAGE_TTL", "20"))
CLEANUP_EVERY = int(os.environ.get("CLEANUP_EVERY", "2"))
APP_VERSION   = "6.2.0"

ADMIN_USERNAME    = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD    = os.environ.get("ADMIN_PASSWORD", "hexabox-admin-change-me")
ADMIN_SESSION_KEY = "admin_logged_in"
APP_START_TIME    = time.time()

if os.environ.get("SECRET_KEY"):
    SECRET_KEY = os.environ["SECRET_KEY"]
elif SECRET_FILE.exists():
    SECRET_KEY = SECRET_FILE.read_text().strip()
else:
    SECRET_KEY = secrets.token_hex(32)
    try:
        SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
        SECRET_FILE.write_text(SECRET_KEY)
    except Exception:
        pass

# ------------------------------------------------------------------
# DB
# ------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS emails (
  id TEXT PRIMARY KEY,
  address TEXT NOT NULL UNIQUE,
  label TEXT,
  created_at INTEGER NOT NULL,
  hidden INTEGER NOT NULL DEFAULT 0,
  inbox_key_hash TEXT,
  inbox_key_preview TEXT,
  inbox_key_created_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_emails_created ON emails(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_emails_key     ON emails(inbox_key_hash);

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY, email_id TEXT NOT NULL,
  sender TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
  received_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  FOREIGN KEY (email_id) REFERENCES emails(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_msg_email ON messages(email_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_msg_exp   ON messages(expires_at);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT NOT NULL,
  key_preview TEXT NOT NULL, created_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0, last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_keys_hash ON api_keys(key_hash);

CREATE TABLE IF NOT EXISTS api_logs (
  id TEXT PRIMARY KEY, api_key_id TEXT,
  method TEXT NOT NULL, path TEXT NOT NULL,
  status_code INTEGER NOT NULL, remote_addr TEXT, created_at INTEGER NOT NULL,
  FOREIGN KEY (api_key_id) REFERENCES api_keys(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_created ON api_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL
);
"""

@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    try:
        yield conn; conn.commit()
    except Exception:
        conn.rollback(); raise
    finally:
        conn.close()

def init_db():
    with db() as c: c.executescript(SCHEMA)
    with db() as c:
        cols = [r["name"] for r in c.execute("PRAGMA table_info(emails)").fetchall()]
        if "inbox_key_hash" not in cols:
            c.execute("ALTER TABLE emails ADD COLUMN inbox_key_hash TEXT")
        if "inbox_key_preview" not in cols:
            c.execute("ALTER TABLE emails ADD COLUMN inbox_key_preview TEXT")
        if "inbox_key_created_at" not in cols:
            c.execute("ALTER TABLE emails ADD COLUMN inbox_key_created_at INTEGER")
        c.execute("CREATE INDEX IF NOT EXISTS idx_emails_key ON emails(inbox_key_hash)")

# ------------------------------------------------------------------
# CSRF
# ------------------------------------------------------------------
_CSRF_SECRET = SECRET_KEY.encode() + b"::csrf"

def _sign(msg): return hmac.new(_CSRF_SECRET, msg, hashlib.sha256).hexdigest()

def make_csrf_token():
    ts = str(int(time.time()))
    rnd = secrets.token_hex(16)
    return f"{ts}.{rnd}.{_sign(f'{ts}.{rnd}'.encode())}"

def verify_csrf_token(token):
    if not token or token.count(".") != 2: return False
    ts, rnd, sig = token.split(".")
    return hmac.compare_digest(sig, _sign(f"{ts}.{rnd}".encode()))

# ------------------------------------------------------------------
# EMAIL HELPERS
# ------------------------------------------------------------------
ADJ  = ["quiet","vector","cipher","nova","orbit","delta","lumen","echo","pixel","axon"]
NOUN = ["wolf","pine","shift","grid","node","byte","flux","core","arc","leaf"]

def _slug(s): return re.sub(r"[^a-z0-9-]", "", (s or "").strip().lower())[:24]

def _make_address(label=None):
    tag = secrets.token_hex(3)
    lab = _slug(label)
    local = f"{lab}.{tag}" if lab else f"{secrets.choice(ADJ)}.{secrets.choice(NOUN)}.{tag}"
    return f"{local}@{LOCAL_DOMAIN}"

def _hash(raw): return hashlib.sha256(raw.encode()).hexdigest()

def _new_inbox_key():
    raw = "ibx_" + secrets.token_urlsafe(28)
    return raw, _hash(raw), raw[:10] + "…" + raw[-4:]

def create_email(label=None):
    eid = secrets.token_urlsafe(12)
    addr = _make_address(label)
    raw_key, kh, preview = _new_inbox_key()
    now = int(time.time())
    with db() as c:
        c.execute("INSERT INTO emails "
                  "(id,address,label,created_at,hidden,inbox_key_hash,"
                  " inbox_key_preview,inbox_key_created_at) "
                  "VALUES (?,?,?,?,0,?,?,?)",
                  (eid, addr, label or None, now, kh, preview, now))
    rec = get_email(eid)
    rec["inbox_key"] = raw_key
    return rec

def get_email(eid):
    with db() as c:
        r = c.execute("SELECT * FROM emails WHERE id=?", (eid,)).fetchone()
        return dict(r) if r else None

def get_email_by_address(addr):
    with db() as c:
        r = c.execute("SELECT * FROM emails WHERE LOWER(address)=?",
                      ((addr or "").strip().lower(),)).fetchone()
        return dict(r) if r else None

def get_email_by_key(raw_key):
    if not raw_key: return None
    with db() as c:
        r = c.execute("SELECT * FROM emails WHERE inbox_key_hash=?",
                      (_hash(raw_key),)).fetchone()
        return dict(r) if r else None

def regenerate_inbox_key(eid):
    raw_key, kh, preview = _new_inbox_key()
    with db() as c:
        c.execute("UPDATE emails SET inbox_key_hash=?, inbox_key_preview=?, "
                  "inbox_key_created_at=? WHERE id=?",
                  (kh, preview, int(time.time()), eid))
    return raw_key

def list_emails(include_hidden=True, search=None, sort="newest"):
    q, a = "SELECT * FROM emails WHERE 1=1", []
    if not include_hidden: q += " AND hidden=0"
    if search:
        q += " AND (address LIKE ? OR label LIKE ?)"
        a += [f"%{search}%", f"%{search}%"]
    q += " ORDER BY created_at DESC" if sort == "newest" else " ORDER BY created_at ASC"
    with db() as c:
        return [dict(r) for r in c.execute(q, a).fetchall()]

def set_hidden(eid, hidden):
    with db() as c:
        c.execute("UPDATE emails SET hidden=? WHERE id=?", (1 if hidden else 0, eid))

def delete_email(eid):
    with db() as c:
        c.execute("DELETE FROM emails WHERE id=?", (eid,))

def stats():
    now = int(time.time())
    with db() as c:
        t = c.execute("SELECT COUNT(*) c FROM emails").fetchone()["c"]
        h = c.execute("SELECT COUNT(*) c FROM emails WHERE hidden=1").fetchone()["c"]
        a = c.execute("SELECT COUNT(*) c FROM messages WHERE expires_at>?", (now,)).fetchone()["c"]
    return {"total_emails": t, "hidden_emails": h, "active_messages": a}

def _cleanup_loop():
    while True:
        try:
            with db() as c:
                c.execute("DELETE FROM messages WHERE expires_at<=?", (int(time.time()),))
        except Exception:
            pass
        time.sleep(CLEANUP_EVERY)

# ------------------------------------------------------------------
# APP
# ------------------------------------------------------------------
app = Flask(__name__, static_folder=None)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,
    PERMANENT_SESSION_LIFETIME=86400,
)
Limiter(get_remote_address, app=app,
        default_limits=["300 per minute"], storage_uri="memory://")

@app.context_processor
def _ctx():
    return dict(CSRF_TOKEN=make_csrf_token(), APP_VERSION=APP_VERSION,
                LOCAL_DOMAIN=LOCAL_DOMAIN, MESSAGE_TTL=MESSAGE_TTL)

def csrf_check():
    if request.method in ("POST","PUT","DELETE","PATCH"):
        tok = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        if not verify_csrf_token(tok):
            abort(403, "CSRF token missing or invalid")

def csrf_ok(fn):
    @wraps(fn)
    def w(*a, **kw):
        csrf_check(); return fn(*a, **kw)
    w.__name__ = fn.__name__
    return w

# ------------------------------------------------------------------
# FAVICON
# ------------------------------------------------------------------
FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
    '<stop offset="0" stop-color="#9274FF"/>'
    '<stop offset="1" stop-color="#62D9ED"/></linearGradient></defs>'
    '<rect width="32" height="32" rx="8" fill="url(#g)"/>'
    '<text x="16" y="22" text-anchor="middle" font-family="Arial,sans-serif"'
    ' font-weight="bold" font-size="18" fill="#0A0C14">H</text></svg>'
)

@app.route("/favicon.ico")
def favicon():
    resp = make_response(FAVICON_SVG)
    resp.headers["Content-Type"] = "image/svg+xml"
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp

# ==================================================================
# API AUTH
# ==================================================================
def _log(master_id, method, path, status):
    with db() as c:
        c.execute("INSERT INTO api_logs (id,api_key_id,method,path,status_code,"
                  "remote_addr,created_at) VALUES (?,?,?,?,?,?,?)",
                  (secrets.token_urlsafe(8), master_id, method, path, status,
                   request.remote_addr, int(time.time())))

def master_auth(fn):
    @wraps(fn)
    def w(*a, **kw):
        raw = request.headers.get("X-API-Key", "")
        if not raw:
            _log(None, request.method, request.path, 401)
            return jsonify(error="missing_api_key"), 401
        with db() as c:
            row = c.execute("SELECT * FROM api_keys WHERE key_hash=? AND revoked=0",
                            (_hash(raw),)).fetchone()
            if not row:
                _log(None, request.method, request.path, 401)
                return jsonify(error="invalid_api_key"), 401
            kid = row["id"]
            c.execute("UPDATE api_keys SET last_used_at=? WHERE id=?",
                      (int(time.time()), kid))
        request.master_key_id = kid
        resp = fn(*a, **kw)
        _log(kid, request.method, request.path, getattr(resp, "status_code", 200))
        return resp
    return w

def inbox_or_master_auth(fn):
    @wraps(fn)
    def w(*a, **kw):
        inbox_raw  = request.headers.get("X-Inbox-Key", "")
        master_raw = request.headers.get("X-API-Key", "")
        if inbox_raw:
            row = get_email_by_key(inbox_raw)
            if not row:
                return jsonify(error="invalid_inbox_key"), 401
            request.inbox = row
            request.master_key_id = None
        elif master_raw:
            with db() as c:
                m = c.execute("SELECT * FROM api_keys WHERE key_hash=? AND revoked=0",
                              (_hash(master_raw),)).fetchone()
                if not m:
                    return jsonify(error="invalid_api_key"), 401
                request.master_key_id = m["id"]
                request.inbox = None
        else:
            return jsonify(error="auth_required",
                           hint="Send X-Inbox-Key or X-API-Key"), 401
        resp = fn(*a, **kw)
        _log(request.master_key_id, request.method, request.path,
             getattr(resp, "status_code", 200))
        return resp
    return w

def _authorize_inbox(eid):
    inbox = getattr(request, "inbox", None)
    if inbox and inbox["id"] != eid:
        abort(403, "Inbox key does not match this inbox")

# ==================================================================
# LAYOUT
# ==================================================================
LAYOUT = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ pt or 'HEXA BOX' }} · HEXA BOX</title>
<link rel="icon" type="image/svg+xml" href="/favicon.ico">
<link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700;800&family=DM+Mono:wght@400;500&display=swap" rel="stylesheet">
<script src="https://unpkg.com/lucide@latest/dist/umd/lucide.js" defer></script>
<style>
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;height:100%;background:#090B12;color:#F2F3FA;
 font-family:'Manrope',system-ui,sans-serif;font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
a{color:inherit;text-decoration:none}
code,pre,.mono{font-family:'DM Mono',ui-monospace,monospace}
h1,h3{margin:0;font-weight:700;letter-spacing:-.01em}
h1{font-size:22px}h3{font-size:15px}
.muted{color:#858BA1}.small{font-size:12px}
.shell{display:flex;min-height:100vh}
.sidebar{width:240px;flex-shrink:0;background:#0D1019;border-right:1px solid #23283A;
 padding:18px 14px;display:flex;flex-direction:column;gap:24px;position:sticky;top:0;height:100vh}
.brand{display:flex;gap:10px;align-items:center;padding:6px 8px}
.brand-mark{width:32px;height:32px;border-radius:9px;
 background:linear-gradient(135deg,#9274FF,#62D9ED);color:#0A0C14;
 display:grid;place-items:center;font-weight:800}
.brand-name{font-weight:800;letter-spacing:.02em}
.brand-tag{font-size:11px;color:#858BA1}
.nav{display:flex;flex-direction:column;gap:2px}
.nav-item{display:flex;gap:10px;align-items:center;padding:9px 10px;border-radius:8px;
 color:#858BA1;font-weight:500;transition:.15s}
.nav-item:hover{background:#141827;color:#F2F3FA}
.nav-item.active{background:linear-gradient(90deg,rgba(146,116,255,.16),rgba(146,116,255,.02));
 color:#F2F3FA;box-shadow:inset 0 0 0 1px #23283A}
.nav-item i{width:16px;height:16px}
.sidebar-footer{display:flex;gap:10px;align-items:center;padding:10px;
 border-top:1px solid #23283A;margin-top:auto}
.status-dot{width:8px;height:8px;border-radius:50%;background:#64D6A0;box-shadow:0 0 12px #64D6A0}
.status-label{font-size:12px;font-weight:600}
.status-sub{font-size:11px;color:#858BA1}
.main{flex:1;display:flex;flex-direction:column;min-width:0}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:16px;
 padding:14px 24px;border-bottom:1px solid #23283A;
 background:rgba(9,11,18,.85);backdrop-filter:blur(8px);position:sticky;top:0;z-index:10}
.breadcrumb{display:flex;align-items:center;gap:8px;color:#858BA1;font-size:13px}
.crumb-current{color:#F2F3FA;font-weight:600}
.topbar-actions{display:flex;align-items:center;gap:10px}
.search{display:flex;align-items:center;gap:8px;background:#141827;
 border:1px solid #23283A;border-radius:8px;padding:7px 10px}
.search input{background:transparent;border:0;color:#F2F3FA;outline:none;width:200px;font:inherit}
.search i{width:15px;height:15px;color:#858BA1}
.chip{display:flex;align-items:center;gap:6px;padding:6px 10px;background:#141827;
 border:1px solid #23283A;border-radius:99px;font-size:12px}
.dot{width:6px;height:6px;border-radius:50%;display:inline-block;background:#64D6A0;
 box-shadow:0 0 8px #64D6A0}
.icon-btn{display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;
 border-radius:8px;background:#141827;border:1px solid #23283A;color:#858BA1;
 cursor:pointer;transition:.15s}
.icon-btn:hover{color:#F2F3FA;border-color:#9274FF}
.icon-btn.danger:hover{border-color:#ff6b6b;color:#ff6b6b}
.icon-btn i{width:15px;height:15px}
.content{padding:24px;display:flex;flex-direction:column;gap:20px}
.page-head{display:flex;justify-content:space-between;align-items:flex-start;
 gap:16px;flex-wrap:wrap}
.flash-wrap{padding:12px 24px 0}
.flash{padding:10px 14px;border-radius:8px;font-size:13px;margin-bottom:6px;
 border:1px solid #23283A;background:#141827}
.flash.success{border-color:rgba(100,214,160,.3);color:#64D6A0}
.flash.info{border-color:rgba(98,217,237,.3);color:#62D9ED}
.flash.danger{border-color:rgba(255,107,107,.3);color:#ff9090}
.card{background:#10131E;border:1px solid #23283A;border-radius:12px;padding:16px;
 box-shadow:0 4px 20px rgba(0,0,0,.25)}
.card-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;gap:8px}
.btn{display:inline-flex;align-items:center;gap:6px;padding:8px 14px;border-radius:8px;
 background:#141827;border:1px solid #23283A;color:#F2F3FA;font:inherit;font-weight:600;
 cursor:pointer;transition:.15s}
.btn:hover{border-color:#9274FF}
.btn.primary{background:linear-gradient(135deg,#9274FF,#A18AFF);border:0;color:#fff}
.btn.primary:hover{filter:brightness(1.08)}
.btn.ghost{background:transparent}
.btn.danger{border-color:rgba(255,107,107,.4);color:#ff9090}
.btn.small{padding:4px 10px;font-size:12px}
.btn i{width:14px;height:14px}
.inline{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row-gap{display:flex;gap:8px;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:6px;padding:6px 10px;background:#141827;
 border:1px solid #23283A;border-radius:99px;font-size:12px;color:#858BA1}
.pill i{width:13px;height:13px}
.input{background:#141827;border:1px solid #23283A;border-radius:8px;
 padding:9px 12px;color:#F2F3FA;font:inherit;outline:none;width:100%}
.input:focus{border-color:#9274FF}
.input-inline{background:#141827;border:1px solid #23283A;border-radius:8px;
 padding:8px 12px;color:#F2F3FA;font:inherit;outline:none;width:160px}
.small-select{width:auto}
textarea.input{resize:vertical;font-family:inherit}
.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.table{width:100%;border-collapse:collapse;font-size:13px}
.table th{text-align:left;font-weight:600;color:#858BA1;font-size:12px;
 padding:8px 10px;border-bottom:1px solid #23283A;text-transform:uppercase;letter-spacing:.06em}
.table td{padding:10px;border-bottom:1px solid #23283A;vertical-align:middle}
.table tr:hover td{background:rgba(255,255,255,.015)}
.actions{display:flex;gap:4px;align-items:center}
.actions form{display:inline}
.badge{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:600}
.badge.ok{background:rgba(100,214,160,.14);color:#64D6A0}
.badge.warn{background:rgba(255,204,102,.14);color:#ffcc66}
.badge.danger{background:rgba(255,107,107,.14);color:#ff9090}
.badge.info{background:rgba(98,217,237,.14);color:#62D9ED}
.list{list-style:none;padding:0;margin:0}
.list-row{display:flex;gap:10px;align-items:center;padding:9px 0;border-bottom:1px solid #23283A}
.list-row:last-child{border-bottom:0}
.list-row i{width:15px;height:15px;color:#858BA1}
.list-row a{flex:1}
.empty{padding:24px;text-align:center;color:#858BA1;font-size:13px}
.row{display:flex;justify-content:space-between;align-items:center;padding:8px 0;
 border-bottom:1px solid #23283A}
.row:last-child{border-bottom:0}
.api-doc{background:#090B12;border:1px solid #23283A;padding:12px;border-radius:8px;
 font-size:12px;overflow-x:auto;color:#62D9ED}
.message-body .meta-row{display:flex;gap:8px;font-size:13px;margin-bottom:10px}
.message-body .body{background:#090B12;border:1px solid #23283A;border-radius:8px;
 padding:16px;white-space:pre-wrap;word-break:break-word;font-size:13px;color:#F2F3FA}
.msg-list{list-style:none;padding:0;margin:0}
.msg-row{display:flex;justify-content:space-between;align-items:center;gap:12px;
 padding:12px 0;border-bottom:1px solid #23283A}
.msg-row:last-child{border-bottom:0}
.msg-subj{font-weight:600;display:block;margin-bottom:2px}
.msg-meta{color:#858BA1;font-size:12px}
.msg-right{display:flex;gap:8px;align-items:center}
.ttl{color:#62D9ED;font-size:12px}
.ttl.warn{color:#ffcc66}.ttl.danger{color:#ff9090}
.stats-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}
.stat{display:flex;gap:12px;align-items:center}
.stat-icon{width:40px;height:40px;border-radius:10px;display:grid;place-items:center;flex-shrink:0}
.stat-icon i{width:18px;height:18px}
.stat-icon.violet{background:rgba(146,116,255,.16);color:#9274FF}
.stat-icon.cyan{background:rgba(98,217,237,.16);color:#62D9ED}
.stat-icon.green{background:rgba(100,214,160,.16);color:#64D6A0}
.stat-value{font-size:20px;font-weight:800}
.stat-label{font-size:12px;color:#858BA1}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.span-2{grid-column:1/-1}
.key-reveal{background:#0A0C14;border:1px dashed #64D6A0;padding:12px;border-radius:8px;
 font-family:'DM Mono',monospace;font-size:12px;word-break:break-all;color:#64D6A0}
@media(max-width:1000px){.stats-grid{grid-template-columns:repeat(2,1fr)}
 .grid-2{grid-template-columns:1fr}}
@media(max-width:860px){.shell{flex-direction:column}
 .sidebar{width:100%;height:auto;position:static;flex-direction:row;
  align-items:center;flex-wrap:wrap;gap:12px}
 .nav{flex-direction:row;flex-wrap:wrap}
 .sidebar-footer{margin-top:0;border-top:0}
 .search input{width:120px}}
@media(max-width:520px){.stats-grid{grid-template-columns:1fr}}
</style></head><body>
<div class="shell">
 <aside class="sidebar">
  <div class="brand"><div class="brand-mark">H</div>
   <div><div class="brand-name">HEXA BOX</div>
    <div class="brand-tag">Your Inbox. Your Control.</div></div></div>
  <nav class="nav">
   <a href="{{ url_for('index') }}" class="nav-item {% if page=='dashboard' %}active{% endif %}">
    <i data-lucide="layout-dashboard"></i><span>Dashboard</span></a>
   <a href="{{ url_for('inboxes') }}" class="nav-item {% if page=='inboxes' %}active{% endif %}">
    <i data-lucide="inbox"></i><span>My Inboxes</span></a>
   <a href="{{ url_for('hidden') }}" class="nav-item {% if page=='hidden' %}active{% endif %}">
    <i data-lucide="eye-off"></i><span>Hidden Emails</span></a>
   <a href="{{ url_for('history') }}" class="nav-item {% if page=='history' %}active{% endif %}">
    <i data-lucide="history"></i><span>Message History</span></a>
   <a href="{{ url_for('messages_log') }}" class="nav-item {% if page=='messages_log' %}active{% endif %}">
    <i data-lucide="activity"></i><span>Live Log</span></a>
   <a href="{{ url_for('api_manager') }}" class="nav-item {% if page=='api' %}active{% endif %}">
    <i data-lucide="braces"></i><span>API Manager</span></a>
   <a href="{{ url_for('settings_page') }}" class="nav-item {% if page=='settings' %}active{% endif %}">
    <i data-lucide="settings"></i><span>Settings</span></a>
   <a href="{{ url_for('admin_dashboard') }}" class="nav-item {% if page=='admin' %}active{% endif %}">
    <i data-lucide="shield"></i><span>Admin</span></a>
   <a href="{{ url_for('about_page') }}" class="nav-item {% if page=='about' %}active{% endif %}">
    <i data-lucide="info"></i><span>About</span></a>
  </nav>
  <div class="sidebar-footer">
   <div class="status-dot"></div>
   <div><div class="status-label">Local test mode</div>
    <div class="status-sub">@{{ LOCAL_DOMAIN }}</div></div>
  </div>
 </aside>
 <div class="main">
  <header class="topbar">
   <div class="breadcrumb"><span>HEXA BOX</span>
    <i data-lucide="chevron-right"></i>
    <span class="crumb-current">{{ crumb or 'Dashboard' }}</span></div>
   <div class="topbar-actions">
    <form class="search" action="{{ url_for('inboxes') }}" method="get">
     <i data-lucide="search"></i>
     <input name="q" placeholder="Search inboxes…" value="{{ search or '' }}">
    </form>
    <div class="chip"><span class="dot"></span> Systems Operational</div>
    <a class="icon-btn" href="{{ url_for('settings_page') }}"><i data-lucide="settings"></i></a>
   </div>
  </header>
  {% with msgs = get_flashed_messages(with_categories=true) %}
   {% if msgs %}<div class="flash-wrap">
    {% for cat,m in msgs %}<div class="flash {{ cat }}">{{ m }}</div>{% endfor %}
   </div>{% endif %}
  {% endwith %}
  <main class="content">{{ body|safe }}</main>
 </div>
</div>
<script>
(function(){
 function init(){ if(window.lucide) window.lucide.createIcons(); }
 if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',init);
 else init();
 function tick(){
  var now=Math.floor(Date.now()/1000);
  document.querySelectorAll('[data-expires]').forEach(function(el){
   var exp=parseInt(el.getAttribute('data-expires'),10);
   var span=el.querySelector('[data-ttl]');
   var left=exp-now;
   var txt=left>0?left+'s':'expired';
   if(span) span.textContent=txt;
   else if(left>0) el.textContent='Expires in '+txt;
   else el.textContent=txt;
   if(left<=0) el.classList.add('danger');
   else if(left<=5) el.classList.add('warn');
  });
 }
 tick(); setInterval(tick,1000);
 if (location.pathname === '/messages-log' ||
     location.pathname.match(/^[/]emails[/][^/]+$/)) {
   setInterval(function(){ location.reload(); }, 3000);
 }
})();
</script>
</body></html>
"""

def render(body, crumb="", page="", pt="HEXA BOX", **kw):
    return render_template_string(LAYOUT, body=body, crumb=crumb, page=page,
                                  pt=pt, **kw)

# ==================================================================
# WEB PAGES
# ==================================================================
@app.route("/")
def index():
    s = stats()
    emails = list_emails()[:5]
    now = int(time.time())
    with db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT m.*, e.address FROM messages m JOIN emails e ON e.id=m.email_id "
            "WHERE m.expires_at>? ORDER BY m.received_at DESC LIMIT 8", (now,)).fetchall()]
        key_count = c.execute("SELECT COUNT(*) c FROM api_keys WHERE revoked=0").fetchone()["c"]
    body = render_template_string("""
<div class="page-head">
  <div><h1>Dashboard</h1>
    <p class="muted">Local simulated inbox · messages auto-expire in {{ MESSAGE_TTL }}s</p></div>
  <form method="post" action="{{ url_for('generate_email') }}" class="inline">
    <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
    <input name="label" placeholder="optional label" class="input-inline">
    <button class="btn primary"><i data-lucide="plus"></i> Generate Email</button>
  </form>
</div>
<section class="stats-grid">
  <div class="card stat"><div class="stat-icon violet"><i data-lucide="mail"></i></div>
    <div><div class="stat-value">{{ stats.total_emails }}</div>
    <div class="stat-label">Saved Emails</div></div></div>
  <div class="card stat"><div class="stat-icon cyan"><i data-lucide="activity"></i></div>
    <div><div class="stat-value">{{ stats.active_messages }}</div>
    <div class="stat-label">Active Messages</div></div></div>
  <div class="card stat"><div class="stat-icon green"><i data-lucide="eye-off"></i></div>
    <div><div class="stat-value">{{ stats.hidden_emails }}</div>
    <div class="stat-label">Hidden Emails</div></div></div>
  <div class="card stat"><div class="stat-icon violet"><i data-lucide="shield-check"></i></div>
    <div><div class="stat-value">Online</div>
    <div class="stat-label">System Status</div></div></div>
</section>
<section class="grid-2">
  <div class="card"><div class="card-head"><h3>Recently Created Emails</h3>
    <a href="{{ url_for('inboxes') }}" class="muted small">View all</a></div>
    {% if emails %}
    <ul class="list">{% for e in emails %}
      <li class="list-row"><i data-lucide="mail"></i>
        <a class="mono" href="{{ url_for('show_email', eid=e.id) }}">{{ e.address }}</a>
        <span class="muted small">{{ e.label or '—' }}</span></li>
    {% endfor %}</ul>
    {% else %}<p class="empty">No emails yet. Generate your first one.</p>{% endif %}
  </div>
  <div class="card"><div class="card-head"><h3>Recent Messages</h3>
    <a href="{{ url_for('messages_log') }}" class="muted small">Live Log</a></div>
    {% if rows %}
    <ul class="list">{% for m in rows %}
      <li class="list-row"><i data-lucide="message-square"></i>
        <a href="{{ url_for('view_message', mid=m.id) }}">{{ m.subject }}</a>
        <span class="muted small">{{ m.sender }}</span></li>
    {% endfor %}</ul>
    {% else %}<p class="empty">No active messages.</p>{% endif %}
  </div>
</section>
<section class="card"><div class="card-head"><h3>API Status</h3>
  <a href="{{ url_for('api_manager') }}" class="muted small">Manage keys</a></div>
  <div class="row-gap">
    <div class="pill"><i data-lucide="key"></i> {{ key_count }} master keys</div>
    <div class="pill"><i data-lucide="mail"></i> per-inbox keys active</div>
    <div class="pill"><i data-lucide="activity"></i> Rate limit active</div>
    <div class="pill"><i data-lucide="shield"></i> CSRF protected</div>
  </div></section>
""", stats=s, emails=emails, rows=rows, key_count=key_count)
    return render(body, crumb="Dashboard", page="dashboard")

@app.route("/inboxes")
def inboxes():
    q = request.args.get("q", "").strip()
    sort = request.args.get("sort", "newest")
    emails = list_emails(True, q or None, sort)
    return _inboxes_view(emails, q, sort, "My Inboxes", "inboxes")

@app.route("/hidden")
def hidden():
    emails = [e for e in list_emails(True) if e["hidden"]]
    return _inboxes_view(emails, "", "newest", "Hidden Emails", "hidden")

def _inboxes_view(emails, search, sort, title, page):
    body = render_template_string("""
<div class="page-head">
  <div><h1>{{ title }}</h1>
    <p class="muted">Saved addresses never expire automatically.</p></div>
  <form method="post" action="{{ url_for('generate_email') }}" class="inline">
    <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
    <input name="label" placeholder="optional label" class="input-inline">
    <button class="btn primary"><i data-lucide="plus"></i> New Inbox</button>
  </form>
</div>
<form class="toolbar" method="get" action="{{ url_for('inboxes') }}">
  <input name="q" value="{{ search }}" placeholder="Search saved inboxes…" class="input" style="max-width:320px">
  <select name="sort" class="input small-select">
    <option value="newest" {% if sort=='newest' %}selected{% endif %}>Newest</option>
    <option value="oldest" {% if sort=='oldest' %}selected{% endif %}>Oldest</option>
  </select>
  <button class="btn">Filter</button>
</form>
<div class="card">
{% if emails %}
<table class="table"><thead><tr>
  <th>Address</th><th>Label</th><th>Inbox Key</th><th>Status</th><th>Actions</th>
</tr></thead><tbody>
{% for e in emails %}
<tr>
  <td class="mono"><a href="{{ url_for('show_email', eid=e.id) }}">{{ e.address }}</a></td>
  <td>{{ e.label or '—' }}</td>
  <td class="mono small">{{ e.inbox_key_preview or '—' }}</td>
  <td>{% if e.hidden %}<span class="badge warn">Hidden</span>{% else %}<span class="badge ok">Active</span>{% endif %}</td>
  <td class="actions">
    <a class="icon-btn" href="{{ url_for('show_email', eid=e.id) }}" title="Open"><i data-lucide="inbox"></i></a>
    {% if e.hidden %}
    <form method="post" action="{{ url_for('unhide_email', eid=e.id) }}">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="icon-btn" title="Unhide"><i data-lucide="eye"></i></button></form>
    {% else %}
    <form method="post" action="{{ url_for('hide_email', eid=e.id) }}">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="icon-btn" title="Hide"><i data-lucide="eye-off"></i></button></form>
    {% endif %}
    <form method="post" action="{{ url_for('delete_email_route', eid=e.id) }}" onsubmit="return confirm('Delete permanently?')">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="icon-btn danger" title="Delete"><i data-lucide="trash-2"></i></button></form>
  </td>
</tr>
{% endfor %}
</tbody></table>
{% else %}<p class="empty">No inboxes yet. Create your first one above.</p>{% endif %}
</div>
""", emails=emails, search=search, sort=sort, title=title)
    return render(body, crumb=title, page=page, search=search)

@app.route("/emails/generate", methods=["POST"])
@csrf_ok
def generate_email():
    label = (request.form.get("label") or "").strip()
    e = create_email(label or None)
    flash(f"Inbox created: {e['address']}", "success")
    flash(f"Inbox API key (COPY NOW, shown once): {e['inbox_key']}", "info")
    return redirect(url_for("show_email", eid=e["id"]))

@app.route("/emails/<eid>")
def show_email(eid):
    e = get_email(eid)
    if not e: abort(404)
    now = int(time.time())
    with db() as c:
        msgs = [dict(r) for r in c.execute(
            "SELECT * FROM messages WHERE email_id=? AND expires_at>? ORDER BY received_at DESC",
            (eid, now)).fetchall()]
    body = render_template_string("""
<div class="page-head">
  <div><h1 class="mono">{{ email.address }}</h1>
    <p class="muted">Label: {{ email.label or '—' }} · Messages auto-delete {{ MESSAGE_TTL }}s after arrival</p></div>
  <div class="row-gap">
    <button class="btn" onclick="navigator.clipboard.writeText('{{ email.address }}')">
      <i data-lucide="copy"></i> Copy email</button>
    <a href="{{ url_for('inboxes') }}" class="btn ghost"><i data-lucide="arrow-left"></i> Back</a>
  </div>
</div>
<div class="card">
  <div class="card-head"><h3>Inbox API Key</h3></div>
  <p class="muted small">This key only allows access to <code>{{ email.address }}</code>.</p>
  <p class="mono small">Preview: <strong>{{ email.inbox_key_preview or '—' }}</strong></p>
  <form method="post" action="{{ url_for('regen_inbox_key', eid=email.id) }}"
        onsubmit="return confirm('Regenerate key? Old key stops working immediately.')">
    <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
    <button class="btn"><i data-lucide="refresh-cw"></i> Regenerate key (shown once)</button>
  </form>
</div>
<div class="card"><div class="card-head"><h3>Inject test message</h3></div>
  <form method="post" action="{{ url_for('inject_message', eid=email.id) }}" class="grid-2">
    <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
    <input name="sender" class="input" placeholder="sender@lab.local" value="test@lab.local">
    <input name="subject" class="input" placeholder="Subject" value="Test message">
    <textarea name="body" class="input span-2" rows="3">Hello from a controlled lab.</textarea>
    <button class="btn primary span-2"><i data-lucide="send"></i>
      Deliver (expires in {{ MESSAGE_TTL }}s)</button>
  </form></div>
<div class="card"><div class="card-head"><h3>Messages</h3>
  <button class="btn ghost" onclick="location.reload()">
    <i data-lucide="refresh-cw"></i> Refresh</button></div>
  {% if messages %}
  <ul class="msg-list" id="msg-list">{% for m in messages %}
    <li class="msg-row" data-expires="{{ m.expires_at }}">
      <div class="msg-main">
        <a href="{{ url_for('view_message', mid=m.id) }}" class="msg-subj">{{ m.subject }}</a>
        <div class="msg-meta"><span>{{ m.sender }}</span></div></div>
      <div class="msg-right">
        <span class="ttl mono" data-ttl>—</span>
        <form method="post" action="{{ url_for('delete_message_route', mid=m.id) }}">
          <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
          <button class="icon-btn danger" title="Delete"><i data-lucide="trash-2"></i></button>
        </form></div></li>
  {% endfor %}</ul>
  {% else %}<p class="empty">No messages yet. Inject one above.</p>{% endif %}
</div>
""", email=e, messages=msgs)
    return render(body, crumb="Inbox", page="inboxes")

@app.route("/emails/<eid>/regen-key", methods=["POST"])
@csrf_ok
def regen_inbox_key(eid):
    if not get_email(eid): abort(404)
    raw = regenerate_inbox_key(eid)
    flash(f"New inbox key (COPY NOW): {raw}", "info")
    return redirect(url_for("show_email", eid=eid))

@app.route("/emails/<eid>/hide", methods=["POST"])
@csrf_ok
def hide_email(eid):
    set_hidden(eid, True); flash("Inbox hidden.", "info")
    return redirect(url_for("inboxes"))

@app.route("/emails/<eid>/unhide", methods=["POST"])
@csrf_ok
def unhide_email(eid):
    set_hidden(eid, False); flash("Inbox restored.", "success")
    return redirect(url_for("hidden"))

@app.route("/emails/<eid>/delete", methods=["POST"])
@csrf_ok
def delete_email_route(eid):
    delete_email(eid); flash("Inbox deleted.", "danger")
    return redirect(url_for("inboxes"))

@app.route("/emails/<eid>/messages", methods=["POST"])
@csrf_ok
def inject_message(eid):
    if not get_email(eid): abort(404)
    sender  = (request.form.get("sender") or "test@lab.local").strip()[:120]
    subject = (request.form.get("subject") or "Test message").strip()[:180]
    body    = (request.form.get("body") or "Hello from controlled lab.").strip()[:8000]
    now = int(time.time())
    with db() as c:
        c.execute("INSERT INTO messages (id,email_id,sender,subject,body,received_at,expires_at)"
                  " VALUES (?,?,?,?,?,?,?)",
                  (secrets.token_urlsafe(12), eid, sender, subject, body,
                   now, now + MESSAGE_TTL))
    return redirect(url_for("show_email", eid=eid))

@app.route("/messages/<mid>")
def view_message(mid):
    with db() as c:
        r = c.execute(
            "SELECT m.*, e.address FROM messages m JOIN emails e ON e.id=m.email_id WHERE m.id=?",
            (mid,)).fetchone()
    if not r: abort(404)
    m = dict(r)
    body = render_template_string("""
<div class="page-head">
  <div><h1>{{ message.subject }}</h1>
    <p class="muted">From {{ message.sender }} → {{ message.address }}</p></div>
  <div class="row-gap">
    <span class="badge info ttl mono" data-expires="{{ message.expires_at }}">Expires in <span data-ttl>—</span></span>
    <form method="post" action="{{ url_for('delete_message_route', mid=message.id) }}">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn danger"><i data-lucide="trash-2"></i> Delete</button></form>
  </div>
</div>
<div class="card message-body">
  <div class="meta-row"><span class="muted">Received:</span>
    <span class="mono">{{ message.received_at }}</span></div>
  <pre class="body">{{ message.body }}</pre>
</div>
""", message=m)
    return render(body, crumb="Message")

@app.route("/messages/<mid>/delete", methods=["POST"])
@csrf_ok
def delete_message_route(mid):
    with db() as c:
        row = c.execute("SELECT email_id FROM messages WHERE id=?", (mid,)).fetchone()
        if not row: abort(404)
        eid = row["email_id"]
        c.execute("DELETE FROM messages WHERE id=?", (mid,))
    flash("Message deleted.", "info")
    return redirect(url_for("show_email", eid=eid))

@app.route("/history")
def history():
    with db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT m.*, e.address FROM messages m JOIN emails e ON e.id=m.email_id "
            "ORDER BY m.received_at DESC LIMIT 200").fetchall()]
    body = render_template_string("""
<div class="page-head"><div><h1>Message History</h1>
  <p class="muted">Currently active messages (max {{ MESSAGE_TTL }}s retention).</p></div></div>
<div class="card">
{% if rows %}
<table class="table"><thead><tr><th>Subject</th><th>To</th><th>From</th><th>Received</th><th></th></tr></thead><tbody>
{% for m in rows %}
<tr><td><a href="{{ url_for('view_message', mid=m.id) }}">{{ m.subject }}</a></td>
  <td class="mono small">{{ m.address }}</td>
  <td class="small">{{ m.sender }}</td>
  <td class="muted small">{{ m.received_at }}</td>
  <td><span class="badge info">TTL {{ MESSAGE_TTL }}s</span></td></tr>
{% endfor %}
</tbody></table>
{% else %}<p class="empty">No active messages.</p>{% endif %}
</div>
""", rows=rows)
    return render(body, crumb="Message History", page="history")

# ==================================================================
# LIVE LOG
# ==================================================================
@app.route("/messages-log")
def messages_log():
    now = int(time.time())
    with db() as c:
        rows = [dict(r) for r in c.execute("""
            SELECT m.*, e.address AS email_address
            FROM messages m JOIN emails e ON e.id = m.email_id
            WHERE m.expires_at > ?
            ORDER BY m.received_at DESC
            LIMIT 500
        """, (now,)).fetchall()]
    body = render_template_string("""
<div class="page-head">
  <div><h1>Live Log</h1>
    <p class="muted">All received messages · TTL {{ MESSAGE_TTL }}s · auto-refresh every 3s</p></div>
  <button class="btn ghost" onclick="location.reload()">
    <i data-lucide="refresh-cw"></i> Refresh</button>
</div>
<div class="card">
  <div class="card-head">
    <h3>Messages ({{ rows|length }})</h3>
    <span class="pill"><i data-lucide="activity"></i> auto-refresh ON</span>
  </div>
  {% if rows %}
  <table class="table" id="log-table">
    <thead><tr>
      <th style="width:240px">Email</th>
      <th style="width:200px">Message</th>
      <th>Body preview</th>
      <th style="width:80px">TTL</th>
      <th style="width:130px">Received</th>
      <th style="width:60px"></th>
    </tr></thead>
    <tbody>
    {% for m in rows %}
    <tr data-expires="{{ m.expires_at }}">
      <td class="mono small">
        <a href="{{ url_for('show_email', eid=m.email_id) }}">{{ m.email_address }}</a>
      </td>
      <td>
        <a href="{{ url_for('view_message', mid=m.id) }}"><strong>{{ m.subject }}</strong></a>
      </td>
      <td class="muted small" style="max-width:380px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">
        {{ m.body[:120] }}{% if m.body|length > 120 %}…{% endif %}
      </td>
      <td><span class="ttl mono" data-ttl>—</span></td>
      <td class="muted small">{{ m.received_at }}</td>
      <td>
        <form method="post" action="{{ url_for('delete_message_route', mid=m.id) }}">
          <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
          <button class="icon-btn danger" title="Delete"><i data-lucide="trash-2"></i></button>
        </form>
      </td>
    </tr>
    {% endfor %}
    </tbody>
  </table>
  {% else %}
    <p class="empty">No messages yet. Inject one via the API or an inbox page.</p>
  {% endif %}
</div>
""", rows=rows)
    return render(body, crumb="Live Log", page="messages_log")

@app.route("/messages-log.json")
def messages_log_json():
    now = int(time.time())
    with db() as c:
        rows = [dict(r) for r in c.execute("""
            SELECT m.id, m.subject, m.sender, m.body, m.received_at, m.expires_at,
                   e.address AS email_address, e.id AS email_id
            FROM messages m JOIN emails e ON e.id = m.email_id
            WHERE m.expires_at > ?
            ORDER BY m.received_at DESC
            LIMIT 500
        """, (now,)).fetchall()]
    return jsonify(rows)

# ==================================================================
# API MANAGER
# ==================================================================
@app.route("/api-manager")
def api_manager():
    with db() as c:
        keys = [dict(r) for r in c.execute(
            "SELECT * FROM api_keys ORDER BY created_at DESC").fetchall()]
        logs = [dict(r) for r in c.execute(
            "SELECT * FROM api_logs ORDER BY created_at DESC LIMIT 50").fetchall()]
    all_emails = list_emails(True)
    body = render_template_string("""
<div class="page-head"><div><h1>API Manager</h1>
  <p class="muted">Every inbox has its own scoped key. Master keys are for admin management.</p></div></div>
<div class="grid-2">
  <div class="card"><div class="card-head"><h3>Create master key</h3></div>
    <form method="post" action="{{ url_for('create_key') }}" class="inline">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <input class="input" name="name" placeholder="Key name" required>
      <button class="btn primary"><i data-lucide="plus"></i> Generate</button></form>
    <p class="muted small">Master keys can create inboxes, list them, manage keys.</p></div>
  <div class="card"><div class="card-head"><h3>Endpoints</h3></div>
    <pre class="api-doc">POST   /api/v1/emails                       (master)
GET    /api/v1/emails                       (master)
GET    /api/v1/emails/{id}                  (master|inbox)
DELETE /api/v1/emails/{id}                  (master)
GET    /api/v1/emails/{id}/messages         (master|inbox)
POST   /api/v1/emails/{id}/messages         (master|inbox)
DELETE /api/v1/messages/{id}                (master|inbox)
GET    /api/v1/lookup?email=...             (master|inbox)
GET    /api/v1/inbox/latest  (X-Inbox-Key)  (inbox)
POST   /api/v1/quick                        (master|inbox)
POST   /api/v1/emails/{id}/key/regenerate   (master)</pre></div>
</div>
<div class="card"><div class="card-head"><h3>Master Keys</h3></div>
{% if keys %}
<table class="table"><thead><tr>
  <th>Name</th><th>Preview</th><th>Created</th><th>Status</th><th></th>
</tr></thead><tbody>
{% for k in keys %}
<tr><td>{{ k.name }}</td>
  <td class="mono small">{{ k.key_preview }}</td>
  <td class="muted small">{{ k.created_at }}</td>
  <td>{% if k.revoked %}<span class="badge danger">Revoked</span>{% else %}<span class="badge ok">Active</span>{% endif %}</td>
  <td>{% if not k.revoked %}
    <form method="post" action="{{ url_for('revoke_key', kid=k.id) }}">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn danger small">Revoke</button></form>
  {% endif %}</td></tr>
{% endfor %}
</tbody></table>
{% else %}<p class="empty">No master keys yet.</p>{% endif %}
</div>
<div class="card"><div class="card-head"><h3>Inbox Keys (per-email)</h3></div>
{% if all_emails %}
<table class="table"><thead><tr>
  <th>Inbox</th><th>Key preview</th><th>Created</th><th></th>
</tr></thead><tbody>
{% for e in all_emails %}
<tr>
  <td class="mono small">{{ e.address }}</td>
  <td class="mono small">{{ e.inbox_key_preview or '—' }}</td>
  <td class="muted small">{{ e.inbox_key_created_at or '—' }}</td>
  <td>
    <form method="post" action="{{ url_for('regen_inbox_key', eid=e.id) }}"
          onsubmit="return confirm('Regenerate key for this inbox?')">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn small">Regenerate</button></form>
  </td>
</tr>
{% endfor %}
</tbody></table>
{% else %}<p class="empty">No inboxes.</p>{% endif %}
</div>
<div class="card"><div class="card-head"><h3>Recent API Requests</h3></div>
{% if logs %}
<table class="table"><thead><tr><th>Method</th><th>Path</th><th>Status</th><th>Time</th></tr></thead><tbody>
{% for l in logs %}
<tr><td class="mono">{{ l.method }}</td>
  <td class="mono small">{{ l.path }}</td>
  <td><span class="badge {% if l.status_code < 400 %}ok{% else %}danger{% endif %}">{{ l.status_code }}</span></td>
  <td class="muted small">{{ l.created_at }}</td></tr>
{% endfor %}
</tbody></table>
{% else %}<p class="empty">No API requests yet.</p>{% endif %}
</div>
""", keys=keys, logs=logs, all_emails=all_emails)
    return render(body, crumb="API Manager", page="api")

@app.route("/api-manager/keys", methods=["POST"])
@csrf_ok
def create_key():
    name = (request.form.get("name") or "New key").strip()[:60]
    raw = "hbx_" + secrets.token_urlsafe(28)
    with db() as c:
        c.execute("INSERT INTO api_keys (id,name,key_hash,key_preview,created_at,revoked)"
                  " VALUES (?,?,?,?,?,0)",
                  (secrets.token_urlsafe(10), name, _hash(raw),
                   raw[:10] + "…" + raw[-4:], int(time.time())))
    flash(f"Master key created (COPY NOW): {raw}", "success")
    return redirect(url_for("api_manager"))

@app.route("/api-manager/keys/<kid>/revoke", methods=["POST"])
@csrf_ok
def revoke_key(kid):
    with db() as c:
        c.execute("UPDATE api_keys SET revoked=1 WHERE id=?", (kid,))
    flash("Master key revoked.", "info")
    return redirect(url_for("api_manager"))

# ==================================================================
# SETTINGS + ABOUT
# ==================================================================
@app.route("/settings", methods=["GET", "POST"])
def settings_page():
    if request.method == "POST":
        csrf_check()
        now = int(time.time())
        with db() as c:
            for k in ("auto_refresh", "show_countdown"):
                v = request.form.get(k, "0")
                c.execute("INSERT INTO settings (key,value,updated_at) VALUES (?,?,?) "
                          "ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                          "updated_at=excluded.updated_at", (k, v, now))
        flash("Settings saved.", "success")
        return redirect(url_for("settings_page"))
    with db() as c:
        s = {r["key"]: r["value"] for r in c.execute("SELECT * FROM settings").fetchall()}
    body = render_template_string("""
<div class="page-head"><div><h1>Settings</h1>
  <p class="muted">Preferences, expiration policy and database info.</p></div></div>
<div class="grid-2">
  <div class="card"><div class="card-head"><h3>Preferences</h3></div>
    <form method="post" action="{{ url_for('settings_page') }}">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <label class="row"><span>Auto refresh inboxes</span>
        <input type="checkbox" name="auto_refresh" value="1" {% if s.get('auto_refresh')=='1' %}checked{% endif %}></label>
      <label class="row"><span>Show message countdown</span>
        <input type="checkbox" name="show_countdown" value="1" {% if s.get('show_countdown')=='1' %}checked{% endif %}></label>
      <button class="btn primary">Save</button></form></div>
  <div class="card"><div class="card-head"><h3>Policy</h3></div>
    <p class="muted">Message expiration fixed at <strong class="mono">{{ MESSAGE_TTL }}s</strong>.</p>
    <p class="muted small">Background cleanup runs every 2s.</p></div>
  <div class="card"><div class="card-head"><h3>Database</h3></div>
    <p class="muted small">Engine: SQLite (WAL) · Location: <code>{{ DB_PATH_DISPLAY }}</code></p></div>
  <div class="card"><div class="card-head"><h3>Application</h3></div>
    <p class="muted small">HEXA BOX v{{ APP_VERSION }} · Domain: <code>@{{ LOCAL_DOMAIN }}</code></p></div>
</div>
""", s=s, DB_PATH_DISPLAY=str(DB_PATH))
    return render(body, crumb="Settings", page="settings")

@app.route("/about")
def about_page():
    body = render_template_string("""
<div class="page-head"><div><h1>About HEXA BOX</h1>
  <p class="muted">Local-first temporary email management platform.</p></div></div>
<div class="card">
  <h3>Important</h3>
  <p class="muted">
    <strong>HEXA BOX is a simulated inbox.</strong>
    Addresses use <code>@{{ LOCAL_DOMAIN }}</code> for demonstration,
    but <strong>do not receive real public internet email</strong>.
    Messages must be injected via the API or the "Inject test message" form.
    All messages are permanently deleted {{ MESSAGE_TTL }}s after reception.
  </p>
  <h3 style="margin-top:16px">API Keys</h3>
  <ul class="muted">
    <li><strong>Master keys</strong> (<code>hbx_…</code>) — admin operations</li>
    <li><strong>Inbox keys</strong> (<code>ibx_…</code>) — scoped to one inbox only</li>
    <li>Send as <code>X-API-Key</code> or <code>X-Inbox-Key</code> header</li>
  </ul>
  <h3 style="margin-top:16px">Version</h3>
  <p class="mono muted">v{{ APP_VERSION }}</p>
</div>
""")
    return render(body, crumb="About", page="about")

# ==================================================================
# ADMIN
# ==================================================================
def admin_required(fn):
    @wraps(fn)
    def w(*a, **kw):
        if not session.get(ADMIN_SESSION_KEY):
            flash("Admin login required.", "danger")
            return redirect(url_for("admin_login"))
        return fn(*a, **kw)
    w.__name__ = fn.__name__
    return w

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        csrf_check()
        u = (request.form.get("username") or "").strip()
        p = (request.form.get("password") or "").strip()
        if u == ADMIN_USERNAME and hmac.compare_digest(p, ADMIN_PASSWORD):
            session[ADMIN_SESSION_KEY] = True
            session.permanent = True
            flash("Welcome, admin.", "success")
            return redirect(url_for("admin_dashboard"))
        flash("Invalid credentials.", "danger")
    body = render_template_string("""
<div class="card" style="max-width:420px;margin:60px auto;">
  <h3>Admin Login</h3>
  <form method="post" action="{{ url_for('admin_login') }}">
    <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
    <label class="row"><span>Username</span></label>
    <input name="username" class="input" autocomplete="username" required>
    <label class="row" style="margin-top:12px"><span>Password</span></label>
    <input name="password" type="password" class="input" autocomplete="current-password" required>
    <button class="btn primary" style="margin-top:16px;width:100%">Sign in</button>
  </form>
</div>
""")
    return render(body, crumb="Admin Login", page="admin")

@app.route("/admin/logout", methods=["POST"])
@csrf_ok
def admin_logout():
    session.pop(ADMIN_SESSION_KEY, None)
    flash("Logged out.", "info")
    return redirect(url_for("index"))

@app.route("/admin")
@admin_required
def admin_dashboard():
    counts = {}
    with db() as c:
        counts["emails"] = c.execute("SELECT COUNT(*) c FROM emails").fetchone()["c"]
        counts["msgs"]   = c.execute("SELECT COUNT(*) c FROM messages").fetchone()["c"]
        counts["keys"]   = c.execute("SELECT COUNT(*) c FROM api_keys WHERE revoked=0").fetchone()["c"]
        counts["logs"]   = c.execute("SELECT COUNT(*) c FROM api_logs").fetchone()["c"]
        keys    = [dict(r) for r in c.execute(
            "SELECT * FROM api_keys ORDER BY created_at DESC").fetchall()]
        logs    = [dict(r) for r in c.execute(
            "SELECT * FROM api_logs ORDER BY created_at DESC LIMIT 30").fetchall()]
        inboxes = [dict(r) for r in c.execute(
            "SELECT * FROM emails ORDER BY created_at DESC").fetchall()]
    uptime_s = int(time.time() - APP_START_TIME)
    uptime_str = f"{uptime_s//86400}d {(uptime_s%86400)//3600}h {(uptime_s%3600)//60}m"
    try:
        cpu = psutil.cpu_percent(interval=0.2) if _HAS_PSUTIL else 0
        mem = psutil.virtual_memory() if _HAS_PSUTIL else None
        mem_used = mem.used // 1024 // 1024 if mem else 0
        mem_total = mem.total // 1024 // 1024 if mem else 0
    except Exception:
        cpu = 0; mem_used = 0; mem_total = 0
    db_bytes = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    body = render_template_string("""
<div class="page-head">
  <div><h1>Admin Panel</h1><p class="muted">System overview &amp; management</p></div>
  <form method="post" action="{{ url_for('admin_logout') }}">
    <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
    <button class="btn danger"><i data-lucide="log-out"></i> Logout</button>
  </form>
</div>
<section class="stats-grid">
  <div class="card stat"><div class="stat-icon violet"><i data-lucide="mail"></i></div>
    <div><div class="stat-value">{{ counts.emails }}</div><div class="stat-label">Inboxes</div></div></div>
  <div class="card stat"><div class="stat-icon cyan"><i data-lucide="message-square"></i></div>
    <div><div class="stat-value">{{ counts.msgs }}</div><div class="stat-label">Active Messages</div></div></div>
  <div class="card stat"><div class="stat-icon green"><i data-lucide="key"></i></div>
    <div><div class="stat-value">{{ counts.keys }}</div><div class="stat-label">Master Keys</div></div></div>
  <div class="card stat"><div class="stat-icon violet"><i data-lucide="file-text"></i></div>
    <div><div class="stat-value">{{ counts.logs }}</div><div class="stat-label">API Logs</div></div></div>
</section>
<section class="grid-2">
  <div class="card"><div class="card-head"><h3>System</h3></div>
    <div class="row"><span>Uptime</span><span class="mono">{{ uptime }}</span></div>
    <div class="row"><span>CPU</span><span class="mono">{{ cpu }}%</span></div>
    <div class="row"><span>RAM</span><span class="mono">{{ mem_used }} / {{ mem_total }} MB</span></div>
    <div class="row"><span>Python</span><span class="mono">{{ py }}</span></div>
    <div class="row"><span>Platform</span><span class="mono">{{ platf }}</span></div>
    <div class="row"><span>DB size</span><span class="mono">{{ db_mb }} MB</span></div>
  </div>
  <div class="card"><div class="card-head"><h3>Quick Actions</h3></div>
    <form method="post" action="{{ url_for('admin_purge_messages') }}"
          onsubmit="return confirm('Purge ALL active messages?')" style="margin-bottom:8px">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn danger" style="width:100%"><i data-lucide="trash-2"></i> Purge messages</button></form>
    <form method="post" action="{{ url_for('admin_purge_logs') }}"
          onsubmit="return confirm('Purge ALL API logs?')" style="margin-bottom:8px">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn danger" style="width:100%"><i data-lucide="file-x"></i> Purge API logs</button></form>
    <form method="post" action="{{ url_for('admin_vacuum') }}">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn" style="width:100%"><i data-lucide="database"></i> Vacuum DB</button></form>
  </div>
</section>
<section class="card"><div class="card-head"><h3>Inboxes</h3></div>
{% if inboxes %}
<table class="table"><thead><tr>
  <th>Address</th><th>Label</th><th>Inbox key</th><th>Hidden</th><th>Actions</th>
</tr></thead><tbody>
{% for e in inboxes %}
<tr>
  <td class="mono"><a href="{{ url_for('show_email', eid=e.id) }}">{{ e.address }}</a></td>
  <td>{{ e.label or '—' }}</td>
  <td class="mono small">{{ e.inbox_key_preview or '—' }}</td>
  <td>{% if e.hidden %}<span class="badge warn">Yes</span>{% else %}<span class="badge ok">No</span>{% endif %}</td>
  <td class="actions">
    <form method="post" action="{{ url_for('regen_inbox_key', eid=e.id) }}"
          onsubmit="return confirm('Regenerate key?')">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn small">Regen key</button></form>
    <form method="post" action="{{ url_for('admin_delete_inbox', eid=e.id) }}"
          onsubmit="return confirm('Delete inbox + all messages?')">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn danger small">Delete</button></form>
  </td>
</tr>
{% endfor %}
</tbody></table>
{% else %}<p class="empty">No inboxes.</p>{% endif %}
</section>
<section class="card"><div class="card-head"><h3>Master API Keys</h3></div>
{% if keys %}
<table class="table"><thead><tr>
  <th>Name</th><th>Preview</th><th>Status</th><th>Actions</th>
</tr></thead><tbody>
{% for k in keys %}
<tr><td>{{ k.name }}</td>
  <td class="mono small">{{ k.key_preview }}</td>
  <td>{% if k.revoked %}<span class="badge danger">Revoked</span>{% else %}<span class="badge ok">Active</span>{% endif %}</td>
  <td class="actions">
    {% if not k.revoked %}
    <form method="post" action="{{ url_for('admin_revoke_key', kid=k.id) }}">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn danger small">Revoke</button></form>
    {% endif %}
    <form method="post" action="{{ url_for('admin_delete_key', kid=k.id) }}"
          onsubmit="return confirm('Delete key permanently?')">
      <input type="hidden" name="csrf_token" value="{{ CSRF_TOKEN }}">
      <button class="btn danger small">Delete</button></form>
  </td></tr>
{% endfor %}
</tbody></table>
{% else %}<p class="empty">No keys.</p>{% endif %}
</section>
<section class="card"><div class="card-head"><h3>Recent API Logs</h3></div>
{% if logs %}
<table class="table"><thead><tr>
  <th>Method</th><th>Path</th><th>Status</th><th>IP</th><th>Time</th>
</tr></thead><tbody>
{% for l in logs %}
<tr><td class="mono">{{ l.method }}</td>
  <td class="mono small">{{ l.path }}</td>
  <td><span class="badge {% if l.status_code < 400 %}ok{% else %}danger{% endif %}">{{ l.status_code }}</span></td>
  <td class="mono small">{{ l.remote_addr or '—' }}</td>
  <td class="muted small">{{ l.created_at }}</td></tr>
{% endfor %}
</tbody></table>
{% else %}<p class="empty">No logs.</p>{% endif %}
</section>
""",
        counts=counts, uptime=uptime_str, cpu=cpu,
        mem_used=mem_used, mem_total=mem_total,
        py=platform.python_version(),
        platf=platform.system() + " " + platform.release(),
        db_mb=round(db_bytes / 1024 / 1024, 2),
        inboxes=inboxes, keys=keys, logs=logs)
    return render(body, crumb="Admin", page="admin")

@app.route("/admin/inboxes/<eid>/delete", methods=["POST"])
@csrf_ok
def admin_delete_inbox(eid):
    if not session.get(ADMIN_SESSION_KEY): abort(403)
    delete_email(eid); flash("Inbox deleted.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/keys/<kid>/revoke", methods=["POST"])
@csrf_ok
def admin_revoke_key(kid):
    if not session.get(ADMIN_SESSION_KEY): abort(403)
    with db() as c:
        c.execute("UPDATE api_keys SET revoked=1 WHERE id=?", (kid,))
    flash("Key revoked.", "info")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/keys/<kid>/delete", methods=["POST"])
@csrf_ok
def admin_delete_key(kid):
    if not session.get(ADMIN_SESSION_KEY): abort(403)
    with db() as c:
        c.execute("DELETE FROM api_keys WHERE id=?", (kid,))
    flash("Key deleted.", "danger")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/messages/purge", methods=["POST"])
@csrf_ok
def admin_purge_messages():
    if not session.get(ADMIN_SESSION_KEY): abort(403)
    with db() as c:
        n = c.execute("DELETE FROM messages").rowcount
    flash(f"{n} messages purged.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/logs/purge", methods=["POST"])
@csrf_ok
def admin_purge_logs():
    if not session.get(ADMIN_SESSION_KEY): abort(403)
    with db() as c:
        n = c.execute("DELETE FROM api_logs").rowcount
    flash(f"{n} logs purged.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/vacuum", methods=["POST"])
@csrf_ok
def admin_vacuum():
    if not session.get(ADMIN_SESSION_KEY): abort(403)
    with db() as c:
        c.execute("VACUUM")
    flash("DB vacuumed.", "success")
    return redirect(url_for("admin_dashboard"))

# ==================================================================
# REST API v1
# ==================================================================
@app.route("/api/v1/emails", methods=["POST"])
@master_auth
def api_create_email():
    data = request.get_json(silent=True) or {}
    label = (data.get("label") or "").strip()[:40] or None
    e = create_email(label)
    return jsonify(
        inbox={k: v for k, v in e.items() if k != "inbox_key"},
        inbox_key=e["inbox_key"],
        note="Save inbox_key now — shown only once. Use X-Inbox-Key header."
    ), 201

@app.route("/api/v1/emails", methods=["GET"])
@master_auth
def api_list_emails():
    return jsonify(list_emails())

@app.route("/api/v1/emails/<eid>", methods=["GET"])
@inbox_or_master_auth
def api_get_email(eid):
    _authorize_inbox(eid)
    e = get_email(eid)
    if not e: return jsonify(error="not_found"), 404
    return jsonify({k: v for k, v in e.items() if k != "inbox_key_hash"})

@app.route("/api/v1/emails/<eid>", methods=["DELETE"])
@master_auth
def api_delete_email(eid):
    if not get_email(eid): return jsonify(error="not_found"), 404
    delete_email(eid); return jsonify(deleted=True)

@app.route("/api/v1/emails/<eid>/messages", methods=["GET"])
@inbox_or_master_auth
def api_get_messages(eid):
    _authorize_inbox(eid)
    if not get_email(eid): return jsonify(error="not_found"), 404
    now = int(time.time())
    with db() as c:
        rows = c.execute("SELECT * FROM messages WHERE email_id=? AND expires_at>? "
                         "ORDER BY received_at DESC", (eid, now)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/v1/emails/<eid>/messages", methods=["POST"])
@inbox_or_master_auth
def api_insert_message(eid):
    _authorize_inbox(eid)
    if not get_email(eid): return jsonify(error="not_found"), 404
    data = request.get_json(silent=True) or {}
    now = int(time.time()); mid = secrets.token_urlsafe(12)
    with db() as c:
        c.execute("INSERT INTO messages (id,email_id,sender,subject,body,received_at,expires_at)"
                  " VALUES (?,?,?,?,?,?,?)",
                  (mid, eid,
                   str(data.get("sender", "test@lab.local"))[:120],
                   str(data.get("subject", "Test message"))[:180],
                   str(data.get("body", "Hello"))[:8000],
                   now, now + MESSAGE_TTL))
    return jsonify(id=mid, expires_at=now + MESSAGE_TTL), 201

@app.route("/api/v1/messages/<mid>", methods=["DELETE"])
@inbox_or_master_auth
def api_delete_message(mid):
    with db() as c:
        row = c.execute("SELECT email_id FROM messages WHERE id=?", (mid,)).fetchone()
        if not row: return jsonify(error="not_found"), 404
        _authorize_inbox(row["email_id"])
        c.execute("DELETE FROM messages WHERE id=?", (mid,))
    return jsonify(deleted=True)

@app.route("/api/v1/lookup", methods=["GET"])
@inbox_or_master_auth
def api_lookup():
    addr = (request.args.get("email") or "").strip().lower()
    if request.inbox:
        if addr and request.inbox["address"].lower() != addr:
            return jsonify(error="forbidden_out_of_scope"), 403
        e = request.inbox
    else:
        if not addr: return jsonify(error="missing_email"), 400
        e = get_email_by_address(addr)
        if not e: return jsonify(error="inbox_not_found"), 404
    with db() as c:
        latest = c.execute(
            "SELECT * FROM messages WHERE email_id=? AND expires_at>? "
            "ORDER BY received_at DESC LIMIT 1",
            (e["id"], int(time.time()))).fetchone()
    if not latest:
        return jsonify(email=e["address"], inbox_id=e["id"], message=None,
                       error="no_messages"), 404
    return jsonify(email=e["address"], inbox_id=e["id"],
                   message=dict(latest),
                   ttl_remaining=max(0, latest["expires_at"] - int(time.time())))

@app.route("/api/v1/inbox/latest", methods=["GET"])
@inbox_or_master_auth
def api_inbox_latest():
    return api_lookup()

@app.route("/api/v1/quick", methods=["POST"])
@inbox_or_master_auth
def api_quick():
    data = request.get_json(silent=True) or {}
    addr = (data.get("email") or "").strip().lower()
    if request.inbox:
        e = request.inbox
        if addr and e["address"].lower() != addr:
            return jsonify(error="forbidden_out_of_scope"), 403
    else:
        if not addr: return jsonify(error="missing_email"), 400
        e = get_email_by_address(addr)
        if not e: return jsonify(error="inbox_not_found"), 404

    body_text = data.get("body")
    if body_text:
        now = int(time.time()); mid = secrets.token_urlsafe(12)
        with db() as c:
            c.execute("INSERT INTO messages (id,email_id,sender,subject,body,received_at,expires_at)"
                      " VALUES (?,?,?,?,?,?,?)",
                      (mid, e["id"],
                       str(data.get("sender", "test@lab.local"))[:120],
                       str(data.get("subject", "Test message"))[:180],
                       str(body_text)[:8000], now, now + MESSAGE_TTL))
    with db() as c:
        latest = c.execute(
            "SELECT * FROM messages WHERE email_id=? AND expires_at>? "
            "ORDER BY received_at DESC LIMIT 1",
            (e["id"], int(time.time()))).fetchone()
    if not latest:
        return jsonify(email=e["address"], inbox_id=e["id"], message=None,
                       error="no_messages"), 404
    return jsonify(email=e["address"], inbox_id=e["id"],
                   message=dict(latest),
                   ttl_remaining=max(0, latest["expires_at"] - int(time.time())))

@app.route("/api/v1/emails/<eid>/key/regenerate", methods=["POST"])
@master_auth
def api_regen_key(eid):
    if not get_email(eid): return jsonify(error="not_found"), 404
    raw = regenerate_inbox_key(eid)
    return jsonify(inbox_id=eid, inbox_key=raw,
                   note="Save now — shown only once")

# ==================================================================
# ERRORS
# ==================================================================
@app.errorhandler(403)
def _403(e):
    if request.path.startswith("/api/"):
        return jsonify(error="forbidden", detail=str(e.description)), 403
    body = '<div class="card"><h3>403 — Forbidden</h3>' \
           '<p class="muted">Access denied.</p><a class="btn primary" href="/">Back</a></div>'
    return render(body, crumb="Error", page="")

@app.errorhandler(404)
def _404(e):
    if request.path.startswith("/api/"): return jsonify(error="not_found"), 404
    body = '<div class="card"><h3>404 — Not Found</h3><a class="btn primary" href="/">Back</a></div>'
    return render(body, crumb="Error", page="")

@app.errorhandler(500)
def _500(e):
    if request.path.startswith("/api/"): return jsonify(error="server_error"), 500
    body = '<div class="card"><h3>500 — Server Error</h3><a class="btn primary" href="/">Back</a></div>'
    return render(body, crumb="Error", page="")

# ==================================================================
# ENTRYPOINT
# ==================================================================
if __name__ == "__main__":
    init_db()
    threading.Thread(target=_cleanup_loop, daemon=True).start()
    port = int(os.environ.get("PORT", 5000))
    host = "0.0.0.0"
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║                    HEXA BOX  v{APP_VERSION}                       ║
║              Your Inbox. Your Control.                       ║
╠══════════════════════════════════════════════════════════════╣
║  Domain:  @{LOCAL_DOMAIN}
║  Host:    {host}   Port: {port}
║  DB:      {DB_PATH}
║  TTL:     {MESSAGE_TTL}s (permanent)
╠══════════════════════════════════════════════════════════════╣
║  Open: http://{host}:{port}
╚══════════════════════════════════════════════════════════════╝
""")
    app.run(host=host, port=port, debug=False)
