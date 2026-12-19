#!/usr/bin/env python3
"""JobBeacon leads portal — searchable leads + outreach dashboard (Flask + SQLite)."""
import base64
import csv
import hashlib
import hmac
import html
import io
import json
import os
import sqlite3
import urllib.parse
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, g, jsonify, render_template, request, Response, make_response

BASE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("DB_PATH", "/data/jobbeacon.db"))
if not Path("/data").exists() and str(DB_PATH).startswith("/data/"):
    DB_PATH = BASE / "jobbeacon.db"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "change-me")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "change-me-token")
UNSUB_SECRET = os.environ.get("UNSUB_SECRET", ADMIN_TOKEN)
SESSION_SECRET = os.environ.get("SESSION_SECRET", ADMIN_TOKEN)
DAILY_CAP = int(os.environ.get("DAILY_CAP", "100"))

try:
    from zoneinfo import ZoneInfo
    ET = ZoneInfo("America/New_York")
except Exception:
    ET = timezone(timedelta(hours=-5))

app = Flask(__name__, template_folder=str(BASE / "templates"), static_folder=str(BASE / "static"))

LEAD_COLUMNS = [
    "lead_key", "name", "title", "headline", "company", "location", "country_code",
    "is_us", "open_signal", "source", "query", "signal", "posted_at", "score",
    "found_at", "status", "status_reason", "email", "email_verified", "verify_status",
    "email_checked_at", "subject", "resend_id", "sent_at", "email_text", "email_html", "updated_at",
]


def db():
    if "db" not in g:
        p = DB_PATH
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(p), timeout=20)
        except Exception:
            conn = sqlite3.connect(str(BASE / "jobbeacon.db"), timeout=20)
        conn.row_factory = sqlite3.Row
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS leads (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          lead_key TEXT UNIQUE NOT NULL,
          name TEXT, title TEXT, headline TEXT, company TEXT, location TEXT, country_code TEXT,
          is_us INTEGER DEFAULT 0, open_signal INTEGER DEFAULT 0, source TEXT, query TEXT, signal TEXT,
          posted_at TEXT, score INTEGER DEFAULT 0, found_at TEXT, status TEXT DEFAULT 'new',
          status_reason TEXT, email TEXT, email_verified INTEGER DEFAULT 0, verify_status TEXT,
          email_checked_at TEXT, subject TEXT, resend_id TEXT, sent_at TEXT,
          email_text TEXT, email_html TEXT, updated_at TEXT
        );
        CREATE TABLE IF NOT EXISTS suppressions (
          email TEXT PRIMARY KEY,
          reason TEXT,
          created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS meta (
          key TEXT PRIMARY KEY,
          value TEXT,
          updated_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_leads_status ON leads(status);
        CREATE INDEX IF NOT EXISTS idx_leads_source ON leads(source);
        CREATE INDEX IF NOT EXISTS idx_leads_email ON leads(email);
        CREATE INDEX IF NOT EXISTS idx_leads_sent_at ON leads(sent_at);
        CREATE INDEX IF NOT EXISTS idx_leads_score ON leads(score);
        """)
        conn.commit()
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exc):
    c = g.pop("db", None)
    if c is not None:
        try:
            c.close()
        except Exception:
            pass


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def admin_ok():
    token = request.headers.get("X-Admin-Token") or ""
    auth = request.headers.get("Authorization") or ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if token and hmac.compare_digest(token, ADMIN_TOKEN):
        return True
    cookie = request.cookies.get("jb_admin") or ""
    if cookie:
        expected = hmac.new(SESSION_SECRET.encode(), b"admin-session", hashlib.sha256).hexdigest()
        if hmac.compare_digest(cookie, expected):
            return True
    return False


def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not admin_ok():
            return jsonify({"error": "unauthorized"}), 401
        return fn(*args, **kwargs)
    return wrapper


def b64d(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode()).decode()


def verify_unsub(token):
    try:
        payload, sig = token.split(".", 1)
        expect = hmac.new(UNSUB_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:20]
        if not hmac.compare_digest(sig, expect):
            return ""
        return b64d(payload).strip().lower()
    except Exception:
        return ""


def mask_email(email):
    if not email or "@" not in email:
        return ""
    local, dom = email.split("@", 1)
    if len(local) <= 2:
        return local[:1] + "***@" + dom
    return local[:2] + "***@" + dom


def row_dict(row, admin=False):
    d = dict(row)
    email = d.get("email") or ""
    d["email_locked"] = bool(email and not admin)
    if not admin:
        d["email"] = mask_email(email) if email else ""
        d.pop("email_text", None)
        d.pop("email_html", None)
    d["is_us"] = bool(d.get("is_us"))
    d["open_signal"] = bool(d.get("open_signal"))
    d["email_verified"] = bool(d.get("email_verified"))
    return d


def filter_sql(args):
    where, params = [], []
    q = (args.get("q") or "").strip()
    if q:
        like = "%" + q.lower() + "%"
        where.append("(lower(name) LIKE ? OR lower(title) LIKE ? OR lower(company) LIKE ? OR lower(location) LIKE ? OR lower(email) LIKE ? OR lower(source) LIKE ?)")
        params += [like] * 6
    status = (args.get("status") or "").strip()
    if status:
        where.append("status = ?")
        params.append(status)
    source = (args.get("source") or "").strip()
    if source:
        where.append("source = ?")
        params.append(source)
    if args.get("us") == "1":
        where.append("is_us = 1")
    if args.get("open") == "1":
        where.append("open_signal = 1")
    if args.get("has_email") == "1":
        where.append("email IS NOT NULL AND email != ''")
    min_score = args.get("min_score")
    if min_score:
        try:
            where.append("score >= ?")
            params.append(int(min_score))
        except Exception:
            pass
    return (" WHERE " + " AND ".join(where)) if where else "", params


def get_meta_map(conn):
    out = {}
    for r in conn.execute("SELECT key, value FROM meta"):
        try:
            out[r["key"]] = json.loads(r["value"])
        except Exception:
            out[r["key"]] = r["value"]
    return out


@app.get("/healthz")
def healthz():
    c = db()
    n = c.execute("SELECT count(*) FROM leads").fetchone()[0]
    return jsonify({"ok": True, "service": "jobbeacon-leads-portal", "leads": n})


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/unsubscribe")
def unsubscribe_get():
    token = request.args.get("t") or ""
    email = verify_unsub(token)
    if not email:
        return render_template("unsubscribe.html", ok=False, email=""), 400
    c = db()
    c.execute("INSERT OR IGNORE INTO suppressions (email, reason, created_at) VALUES (?, ?, ?)", (email, "unsubscribe", now_iso()))
    c.execute("UPDATE leads SET status = 'suppressed', updated_at = ? WHERE lower(email) = ?", (now_iso(), email))
    c.commit()
    return render_template("unsubscribe.html", ok=True, email=email)


@app.post("/unsubscribe")
def unsubscribe_post():
    token = request.args.get("t") or (request.get_json(silent=True) or {}).get("t") or ""
    email = verify_unsub(token)
    if not email:
        return jsonify({"ok": False, "error": "invalid token"}), 400
    c = db()
    c.execute("INSERT OR IGNORE INTO suppressions (email, reason, created_at) VALUES (?, ?, ?)", (email, "unsubscribe", now_iso()))
    c.execute("UPDATE leads SET status = 'suppressed', updated_at = ? WHERE lower(email) = ?", (now_iso(), email))
    c.commit()
    return jsonify({"ok": True, "email": email})


@app.post("/api/admin/login")
def admin_login():
    data = request.get_json(silent=True) or {}
    if not hmac.compare_digest(str(data.get("password") or ""), str(ADMIN_PASSWORD)):
        return jsonify({"error": "invalid password"}), 401
    expected = hmac.new(SESSION_SECRET.encode(), b"admin-session", hashlib.sha256).hexdigest()
    resp = jsonify({"ok": True})
    resp.set_cookie("jb_admin", expected, httponly=True, secure=request.is_secure, samesite="Lax", max_age=7 * 86400)
    return resp


@app.post("/api/admin/logout")
def admin_logout():
    resp = jsonify({"ok": True})
    resp.delete_cookie("jb_admin")
    return resp


@app.get("/api/admin/check")
def admin_check():
    return jsonify({"authenticated": admin_ok()})


@app.get("/api/stats")
def api_stats():
    c = db()
    admin = admin_ok()
    total = c.execute("SELECT count(*) FROM leads").fetchone()[0]
    by_status = {r["status"] or "unknown": r["n"] for r in c.execute("SELECT status, count(*) n FROM leads GROUP BY status")}
    by_source = [{"source": r["source"] or "unknown", "n": r["n"]} for r in c.execute("SELECT source, count(*) n FROM leads GROUP BY source ORDER BY n DESC")]
    verified = c.execute("SELECT count(*) FROM leads WHERE email_verified = 1").fetchone()[0]
    us = c.execute("SELECT count(*) FROM leads WHERE is_us = 1").fetchone()[0]
    openw = c.execute("SELECT count(*) FROM leads WHERE open_signal = 1").fetchone()[0]
    ready = c.execute("SELECT count(*) FROM leads WHERE status = 'ready' AND email IS NOT NULL AND email != ''").fetchone()[0]
    sent_total = c.execute("SELECT count(*) FROM leads WHERE sent_at IS NOT NULL AND sent_at != ''").fetchone()[0]
    supp = c.execute("SELECT count(*) FROM suppressions").fetchone()[0]
    now = datetime.now(timezone.utc)
    since = (now - timedelta(hours=24)).isoformat()
    sent_24h = c.execute("SELECT count(*) FROM leads WHERE sent_at >= ?", (since,)).fetchone()[0]
    now_et = now.astimezone(ET)
    today_et = now_et.strftime("%Y-%m-%d")
    sent_today = 0
    for r in c.execute("SELECT sent_at FROM leads WHERE sent_at IS NOT NULL AND sent_at != ''"):
        try:
            dt = datetime.fromisoformat((r["sent_at"] or "").replace("Z", "+00:00"))
            if dt.astimezone(ET).strftime("%Y-%m-%d") == today_et:
                sent_today += 1
        except Exception:
            pass
    meta = get_meta_map(c)
    costs = meta.get("costs") if isinstance(meta.get("costs"), dict) else {}
    return jsonify({
        "generated_at": now_iso(),
        "admin": admin,
        "total_leads": total,
        "by_status": by_status,
        "by_source": by_source,
        "verified": verified,
        "us": us,
        "open_to_work": openw,
        "ready": ready,
        "sent_total": sent_total,
        "sent_last_24h": sent_24h,
        "sent_today_et": sent_today,
        "daily_cap": DAILY_CAP,
        "suppressions": supp,
        "cost_today_usd": costs.get(today_et, 0),
        "costs": costs,
    })


@app.get("/api/meta")
def api_meta():
    c = db()
    statuses = [r["status"] for r in c.execute("SELECT DISTINCT status FROM leads WHERE status IS NOT NULL ORDER BY status")]
    sources = [r["source"] for r in c.execute("SELECT DISTINCT source FROM leads WHERE source IS NOT NULL ORDER BY source")]
    return jsonify({"statuses": statuses, "sources": sources, "daily_cap": DAILY_CAP})


@app.get("/api/leads")
def api_leads():
    c = db()
    admin = admin_ok()
    where, params = filter_sql(request.args)
    try:
        page = max(1, int(request.args.get("page") or 1))
        per_page = min(200, max(1, int(request.args.get("per_page") or 50)))
    except Exception:
        page, per_page = 1, 50
    sort = request.args.get("sort") or "score"
    sort_map = {"score": "score DESC, found_at DESC", "found_at": "found_at DESC", "name": "lower(name) ASC", "status": "status ASC, score DESC", "sent_at": "sent_at DESC"}
    order = sort_map.get(sort, sort_map["score"])
    total = c.execute("SELECT count(*) FROM leads" + where, params).fetchone()[0]
    rows = c.execute("SELECT * FROM leads" + where + f" ORDER BY {order} LIMIT ? OFFSET ?", params + [per_page, (page - 1) * per_page]).fetchall()
    return jsonify({
        "total": total, "page": page, "pages": max(1, (total + per_page - 1) // per_page), "per_page": per_page,
        "items": [row_dict(r, admin) for r in rows],
    })


@app.get("/api/export.csv")
@require_admin
def api_export():
    c = db()
    where, params = filter_sql(request.args)
    rows = c.execute("SELECT * FROM leads" + where + " ORDER BY score DESC, found_at DESC", params).fetchall()
    out = io.StringIO()
    cols = ["found_at", "score", "status", "name", "title", "company", "location", "email", "email_verified", "source", "query", "signal", "posted_at", "linkedin_url", "subject", "sent_at", "resend_id"]
    w = csv.writer(out)
    w.writerow(cols)
    for r in rows:
        d = dict(r)
        w.writerow([
            d.get("found_at") or "", d.get("score") or "", d.get("status") or "", d.get("name") or "", d.get("title") or "",
            d.get("company") or "", d.get("location") or "", d.get("email") or "", int(bool(d.get("email_verified"))),
            d.get("source") or "", d.get("query") or "", d.get("signal") or "", d.get("posted_at") or "",
            d.get("lead_key") or "", d.get("subject") or "", d.get("sent_at") or "", d.get("resend_id") or "",
        ])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=jobbeacon-leads.csv"})


@app.get("/api/outreach/sends")
@require_admin
def api_sends():
    c = db()
    rows = c.execute("SELECT * FROM leads WHERE sent_at IS NOT NULL AND sent_at != '' ORDER BY sent_at DESC LIMIT 300").fetchall()
    items = []
    for r in rows:
        d = row_dict(r, True)
        d.pop("email_text", None)
        d.pop("email_html", None)
        items.append(d)
    return jsonify({"items": items, "total": len(items)})


@app.get("/api/outreach/email")
@require_admin
def api_email():
    key = request.args.get("lead_key") or ""
    c = db()
    r = c.execute("SELECT * FROM leads WHERE lead_key = ?", (key,)).fetchone()
    if not r:
        return jsonify({"error": "not found"}), 404
    d = dict(r)
    return jsonify({"lead_key": d.get("lead_key"), "email": d.get("email"), "subject": d.get("subject"), "sent_at": d.get("sent_at"), "resend_id": d.get("resend_id"), "text": d.get("email_text") or "", "html": d.get("email_html") or ""})


@app.get("/api/outreach/suppressions")
@require_admin
def api_suppressions():
    c = db()
    items = [dict(r) for r in c.execute("SELECT email, reason, created_at FROM suppressions ORDER BY created_at DESC LIMIT 1000")]
    return jsonify({"items": items})


@app.post("/api/outreach/suppressions")
@require_admin
def api_add_suppressions():
    data = request.get_json(silent=True) or {}
    emails = data.get("emails")
    if not isinstance(emails, list):
        emails = [data.get("email")] if data.get("email") else []
    reason = data.get("reason") or "manual"
    c = db()
    n = 0
    for e in emails:
        em = str(e or "").strip().lower()
        if not em or "@" not in em:
            continue
        c.execute("INSERT OR IGNORE INTO suppressions (email, reason, created_at) VALUES (?, ?, ?)", (em, reason, now_iso()))
        c.execute("UPDATE leads SET status = 'suppressed', updated_at = ? WHERE lower(email) = ? AND status NOT IN ('sent')", (now_iso(), em))
        n += 1
    c.commit()
    return jsonify({"ok": True, "processed": n})


@app.post("/api/sync/leads")
@require_admin
def api_sync_leads():
    data = request.get_json(silent=True) or {}
    leads = data.get("leads")
    if not isinstance(leads, list):
        return jsonify({"error": "leads list required"}), 400
    c = db()
    now = now_iso()
    upserted = 0
    cols = LEAD_COLUMNS
    placeholders = ",".join(["?"] * len(cols))
    updates = ",".join([f"{x}=excluded.{x}" for x in cols if x != "lead_key"])
    sql = f"INSERT INTO leads ({','.join(cols)}) VALUES ({placeholders}) ON CONFLICT(lead_key) DO UPDATE SET {updates}"
    for l in leads:
        if not isinstance(l, dict):
            continue
        key = str(l.get("lead_key") or l.get("url") or "").strip()
        if not key:
            continue
        vals = []
        for col in cols:
            if col == "lead_key":
                vals.append(key)
            elif col in ("is_us", "open_signal", "email_verified"):
                vals.append(1 if l.get(col) else 0)
            elif col == "updated_at":
                vals.append(l.get("updated_at") or now)
            else:
                vals.append(l.get(col) if l.get(col) is not None else "")
        c.execute(sql, vals)
        upserted += 1
    meta = data.get("meta")
    if isinstance(meta, dict):
        for k, v in meta.items():
            c.execute("INSERT INTO meta (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (k, json.dumps(v), now))
    c.commit()
    return jsonify({"ok": True, "upserted": upserted})


@app.get("/api/outreach/stats")
def api_outreach_stats():
    c = db()
    return jsonify({
        "total": c.execute("SELECT count(*) FROM leads").fetchone()[0],
        "ready": c.execute("SELECT count(*) FROM leads WHERE status='ready'").fetchone()[0],
        "sent": c.execute("SELECT count(*) FROM leads WHERE sent_at IS NOT NULL AND sent_at != ''").fetchone()[0],
        "suppressions": c.execute("SELECT count(*) FROM suppressions").fetchone()[0],
        "daily_cap": DAILY_CAP,
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "3000")), debug=False)
