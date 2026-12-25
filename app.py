"""Minimal storage API for browser-encrypted Bin-chan pastes."""
import base64
import os
import re
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, g, jsonify, render_template, request, send_from_directory
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.exceptions import HTTPException
from argon2.low_level import Type as Argon2Type, hash_secret_raw

app = Flask(__name__)
app.config.update(
    DATABASE=os.environ.get("DATABASE_URL", "db.sqlite3"),
    MAX_CONTENT_LENGTH=int(os.environ.get("MAX_REQUEST_BYTES", str(1024 * 1024))),
    MAX_PASTE_BYTES=int(os.environ.get("MAX_PASTE_BYTES", str(512 * 1024))),
    RATE_LIMIT=int(os.environ.get("RATE_LIMIT", "30")),
    RATE_LIMIT_WINDOW=int(os.environ.get("RATE_LIMIT_WINDOW", "60")),
    READ_RATE_LIMIT=int(os.environ.get("READ_RATE_LIMIT", "120")),
    PASSWORD_READ_RATE_LIMIT=int(os.environ.get("PASSWORD_READ_RATE_LIMIT", "10")),
    TRUSTED_PROXY_COUNT=int(os.environ.get("TRUSTED_PROXY_COUNT", "0")),
    BURN_AFTER_READING=os.environ.get("BURN_AFTER_READING", "true").lower() == "true",
    CLEANUP_INTERVAL=int(os.environ.get("CLEANUP_INTERVAL", "60")),
)
if app.config["TRUSTED_PROXY_COUNT"] > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=app.config["TRUSTED_PROXY_COUNT"], x_proto=app.config["TRUSTED_PROXY_COUNT"])
ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,40}$")
RESERVED_IDS = {"not-found"}
B64_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=10, isolation_level=None)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA busy_timeout=10000")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    os.makedirs(os.path.dirname(app.config["DATABASE"]) or ".", exist_ok=True)
    db = get_db()
    db.execute("PRAGMA journal_mode=WAL")
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "texts" in tables:
        raise RuntimeError("Legacy Bin-chan database detected; start with a fresh database for client-side encryption.")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS pastes (
            id TEXT PRIMARY KEY,
            ciphertext TEXT NOT NULL,
            iv TEXT NOT NULL,
            salt TEXT,
            password_protected INTEGER NOT NULL CHECK(password_protected IN (0,1)),
            key_mode TEXT NOT NULL CHECK(key_mode IN ('fragment','name','password')),
            expires_at INTEGER NOT NULL,
            burn_after_reading INTEGER NOT NULL CHECK(burn_after_reading IN (0,1))
        );
        CREATE INDEX IF NOT EXISTS pastes_expiry_idx ON pastes(expires_at);
        CREATE TABLE IF NOT EXISTS rate_events (
            bucket TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS rate_events_lookup_idx ON rate_events(bucket, created_at);
    """)
    db.execute("BEGIN IMMEDIATE")
    try:
        columns = {row["name"] for row in db.execute("PRAGMA table_info(pastes)")}
        if "key_mode" not in columns:
            db.execute("ALTER TABLE pastes ADD COLUMN key_mode TEXT NOT NULL DEFAULT 'fragment'")
            db.execute("UPDATE pastes SET key_mode='password' WHERE password_protected=1")
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise


def rate_limited(read=False):
    """SQLite-backed rate limiter shared by workers; buckets contain no request data."""
    def decorate(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            now = int(datetime.now(timezone.utc).timestamp())
            window = app.config["RATE_LIMIT_WINDOW"]
            limit = app.config["READ_RATE_LIMIT"] if read else app.config["RATE_LIMIT"]
            if request.endpoint == "get_public_text" and request.headers.get("pswd"):
                limit = app.config["PASSWORD_READ_RATE_LIMIT"]
            # Flask's remote_addr is used only for a short-lived limiter bucket.
            bucket = f"{request.remote_addr or 'unknown'}:{view.__name__}"
            if request.endpoint == "get_public_text" and request.headers.get("pswd"):
                bucket += ":password"
            db = get_db()
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM rate_events WHERE created_at < ?", (now - window,))
            count = db.execute("SELECT COUNT(*) FROM rate_events WHERE bucket=? AND created_at>=?", (bucket, now-window)).fetchone()[0]
            if count >= limit:
                db.execute("COMMIT")
                return jsonify(error="Too many requests. Please try again later."), 429
            db.execute("INSERT INTO rate_events(bucket,created_at) VALUES(?,?)", (bucket, now))
            db.execute("COMMIT")
            return view(*args, **kwargs)
        return wrapped
    return decorate


def parse_expiry(value):
    if type(value) is not int or value < 60 or value > 604800:
        raise ValueError
    return int(datetime.now(timezone.utc).timestamp()) + value


@app.before_request
def initialize():
    if not getattr(app, "_db_ready", False):
        init_db()
        app._db_ready = True


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path.startswith("/api/") or request.path != "/":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/not-found")
def not_found_page():
    return render_template("404.html"), 404


@app.get("/robots.txt")
def robots_txt():
    return send_from_directory(os.path.join(app.root_path, "static", "files"), "robots.txt", mimetype="text/plain")


@app.get("/sitemap.xml")
def sitemap():
    return send_from_directory(os.path.join(app.root_path, "static", "files"), "sitemap.xml", mimetype="application/xml")


@app.get("/<paste_id>")
@rate_limited(read=True)
def view_paste(paste_id):
    if not ID_RE.fullmatch(paste_id):
        return render_template("404.html"), 404
    return render_template("shared_text.html", paste_id=paste_id)


@app.post("/api/pastes")
@rate_limited()
def create_paste():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Expected a JSON object."), 400
    if set(data) != {"ciphertext", "iv", "salt", "password_protected", "key_mode", "expires_in", "burn_after_reading", "custom_id"}:
        return jsonify(error="Invalid payload fields."), 400
    ciphertext, iv, salt = data["ciphertext"], data["iv"], data["salt"]
    protected, key_mode = data["password_protected"], data["key_mode"]
    burn, expires_in, custom_id = data["burn_after_reading"], data["expires_in"], data["custom_id"]
    if (not isinstance(ciphertext, str) or not B64_RE.fullmatch(ciphertext) or
            len(ciphertext) < 22 or len(ciphertext) > ((app.config["MAX_PASTE_BYTES"] + 16 + 2) // 3) * 4 or
            not isinstance(iv, str) or not B64_RE.fullmatch(iv) or len(iv) != 16 or
            not isinstance(protected, bool) or not isinstance(burn, bool) or
            not isinstance(key_mode, str) or key_mode not in ("fragment", "name", "password")):
        return jsonify(error="Malformed encrypted payload."), 400
    if not isinstance(custom_id, str) or (custom_id and not ID_RE.fullmatch(custom_id)):
        return jsonify(error="Custom link must be 3-40 letters, numbers, underscores, or hyphens."), 400
    if custom_id.casefold() in RESERVED_IDS:
        return jsonify(error="That custom link is reserved."), 400
    if (protected != (key_mode == "password") or
            (key_mode == "name" and not custom_id) or
            (key_mode == "fragment" and custom_id)):
        return jsonify(error="Encryption mode does not match the link settings."), 400
    if protected:
        if not isinstance(salt, str) or not B64_RE.fullmatch(salt) or len(salt) != 22:
            return jsonify(error="Password protected pastes require a 128-bit salt."), 400
    elif salt is not None:
        return jsonify(error="Salt is only valid for password protected pastes."), 400
    try:
        raw_ciphertext = base64.urlsafe_b64decode(ciphertext + "=" * ((4 - len(ciphertext) % 4) % 4))
        if len(raw_ciphertext) < 16 or len(raw_ciphertext) > app.config["MAX_PASTE_BYTES"] + 16:
            raise ValueError
        expires_at = parse_expiry(expires_in)
    except (ValueError, TypeError):
        return jsonify(error="Malformed payload or expiry must be 60 to 604800 seconds."), 400
    paste_id = custom_id or uuid.uuid4().hex
    db = get_db()
    try:
        db.execute("INSERT INTO pastes (id,ciphertext,iv,salt,password_protected,key_mode,expires_at,burn_after_reading) VALUES(?,?,?,?,?,?,?,?)", (paste_id, ciphertext, iv, salt, int(protected), key_mode, expires_at, int(burn and app.config["BURN_AFTER_READING"])))
    except sqlite3.IntegrityError:
        return jsonify(error="That custom link is already taken."), 409
    return jsonify(id=paste_id), 201


@app.get("/api/pastes/<paste_id>")
@rate_limited(read=True)
def get_paste(paste_id):
    if not ID_RE.fullmatch(paste_id):
        return jsonify(error="Not found."), 404
    db = get_db()
    now = int(datetime.now(timezone.utc).timestamp())
    # A single write transaction serializes single-use reads across processes.
    db.execute("BEGIN IMMEDIATE")
    row = db.execute("SELECT * FROM pastes WHERE id=? AND expires_at>?", (paste_id, now)).fetchone()
    if row is None:
        db.execute("DELETE FROM pastes WHERE id=? AND expires_at<=?", (paste_id, now))
        db.execute("COMMIT")
        return jsonify(error="Paste not found or expired."), 404
    result = {"ciphertext": row["ciphertext"], "iv": row["iv"], "salt": row["salt"], "password_protected": bool(row["password_protected"]), "key_mode": row["key_mode"], "expires_at": row["expires_at"]}
    if row["burn_after_reading"]:
        db.execute("DELETE FROM pastes WHERE id=?", (paste_id,))
    db.execute("COMMIT")
    return jsonify(result)


@app.get("/api/pastes/<paste_id>/info")
@rate_limited(read=True)
def get_paste_info(paste_id):
    if not ID_RE.fullmatch(paste_id):
        return jsonify(error="Not found."), 404
    now = int(datetime.now(timezone.utc).timestamp())
    row = get_db().execute("SELECT key_mode, expires_at FROM pastes WHERE id=? AND expires_at>?", (paste_id, now)).fetchone()
    if row is None:
        return jsonify(error="Paste not found or expired."), 404
    return jsonify(key_mode=row["key_mode"], expires_at=row["expires_at"])


@app.get("/text/<paste_id>")
@rate_limited(read=True)
def get_public_text(paste_id):
    """Terminal plaintext endpoint for public name links and explicit password-header use."""
    if not ID_RE.fullmatch(paste_id):
        return "Text not found or expired.", 404
    db = get_db()
    now = int(datetime.now(timezone.utc).timestamp())
    row = db.execute("SELECT ciphertext, iv, salt, key_mode, burn_after_reading, expires_at FROM pastes WHERE id=? AND expires_at>?", (paste_id, now)).fetchone()
    if row is None:
        return "Text not found or expired.", 404
    if row["key_mode"] not in ("name", "password"):
        return "This paste is not available as plaintext. Use the browser or local client.", 403
    try:
        if row["key_mode"] == "name":
            key = HKDF(algorithm=hashes.SHA256(), length=32,
                       salt=b"bin-chan public link mode v1",
                       info=b"bin-chan named paste key").derive(paste_id.encode("utf-8"))
        else:
            password = request.headers.get("pswd")
            if not password:
                return "A password is required in the pswd header.", 403
            try:
                password_bytes = password.encode("latin-1")
            except UnicodeEncodeError:
                return "Password header encoding is invalid.", 400
            if len(password_bytes) < 12 or len(password_bytes) > 1024:
                return "Password must be 12-1024 bytes.", 403
            salt = base64.urlsafe_b64decode(row["salt"] + "=" * ((4 - len(row["salt"]) % 4) % 4))
            password_key = hash_secret_raw(password_bytes, salt, time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, type=Argon2Type.ID, version=19)
            key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                       info=b"bin-chan paste key v1").derive(password_key)
        ciphertext = base64.urlsafe_b64decode(row["ciphertext"] + "=" * ((4 - len(row["ciphertext"]) % 4) % 4))
        plaintext = AESGCM(key).decrypt(base64.urlsafe_b64decode(row["iv"] + "=" * ((4 - len(row["iv"]) % 4) % 4)), ciphertext, None)
        text = plaintext.decode("utf-8")
    except (InvalidTag, UnicodeDecodeError, ValueError):
        if row["key_mode"] == "password":
            return "Password is incorrect or paste data is damaged.", 403
        app.logger.error("Public paste decryption failed")
        return "Paste data is damaged.", 500
    if row["burn_after_reading"]:
        db.execute("BEGIN IMMEDIATE")
        exists = db.execute("SELECT 1 FROM pastes WHERE id=? AND expires_at>?", (paste_id, int(datetime.now(timezone.utc).timestamp()))).fetchone()
        if exists is None:
            db.execute("COMMIT")
            return "Text not found or expired.", 404
        db.execute("DELETE FROM pastes WHERE id=?", (paste_id,))
        db.execute("COMMIT")
    return text, 200, {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"}


@app.cli.command("cleanup")
def cleanup():
    init_db()
    deleted = get_db().execute("DELETE FROM pastes WHERE expires_at<=?", (int(datetime.now(timezone.utc).timestamp()),)).rowcount
    print(f"Removed {deleted} expired pastes")


@app.cli.command("cleanup-loop")
def cleanup_loop():
    """Periodically remove expired rows even when the web app is idle."""
    interval = max(1, app.config["CLEANUP_INTERVAL"])
    while True:
        with app.app_context():
            init_db()
            deleted = get_db().execute(
                "DELETE FROM pastes WHERE expires_at<=?",
                (int(datetime.now(timezone.utc).timestamp()),),
            ).rowcount
            if deleted:
                app.logger.info("Removed %s expired pastes", deleted)
        time.sleep(interval)


@app.errorhandler(413)
def too_large(_error):
    return jsonify(error="Encrypted payload is too large."), 413


@app.errorhandler(404)
def page_not_found(_error):
    return render_template("404.html"), 404


@app.errorhandler(Exception)
def handle_error(error):
    if isinstance(error, HTTPException):
        return error
    app.logger.error("Request failed (%s)", type(error).__name__)
    return jsonify(error="Request failed."), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=1972)
