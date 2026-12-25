import os
import re
import uuid
import base64
import hashlib
import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, request, render_template, url_for, jsonify, g, session, send_from_directory, make_response
from cryptography.fernet import Fernet
from apscheduler.schedulers.background import BackgroundScheduler
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or os.urandom(32)

# Configurations
app.config['DATABASE'] = os.environ.get('DATABASE_URL', 'db.sqlite3')
app.config['MAX_CONTENT_LENGTH'] = 64 * 1024
app.config['TRUSTED_PROXY_COUNT'] = int(os.environ.get('TRUSTED_PROXY_COUNT', '0'))
app.config['RATE_LIMIT'] = 50
app.config['RATE_LIMIT_DURATION'] = 1  # minutes
app.config['READ_RATE_LIMIT'] = 120
app.config['READ_RATE_LIMIT_DURATION'] = 1  # minutes
app.config['COOLDOWN_PERIOD'] = 5  # minutes
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('COOKIE_SECURE', 'true').lower() == 'true'
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
if app.config['TRUSTED_PROXY_COUNT'] > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=app.config['TRUSTED_PROXY_COUNT'], x_proto=app.config['TRUSTED_PROXY_COUNT'])

db_initialized = False
logging.basicConfig(level=logging.WARNING)
logger = logging.getLogger(__name__)

# Database Operations
def get_db():
    """Get a database connection.

    Returns:
        sqlite3 connection object
    """
    try:
        if 'db' not in g:
            db_path = app.config['DATABASE']
            logger.debug(f"Attempting to connect to database at: {os.path.abspath(db_path)}")
            g.db = sqlite3.connect(db_path)
            g.db.row_factory = sqlite3.Row
        return g.db
    except sqlite3.Error as e:
        logger.error(f"Database connection error: {e}")
        raise

def close_db(exception=None):
    """Close the database connection.
    """
    db = g.pop('db', None)
    if db is not None:
        db.close()

app.teardown_appcontext(close_db)

def init_db():
    """Initialize the database and create necessary tables if they don't exist.
    """
    try:
        db_path = app.config['DATABASE']
        logger.debug(f"Initializing database at: {os.path.abspath(db_path)}")
        
        # Ensure the directory exists
        os.makedirs(os.path.dirname(db_path) or '.', exist_ok=True)
        
        # Use the app's connection method
        db = get_db()
        cursor = db.cursor()

        logger.info("Database connection established.")

        # Enable foreign key constraints
        cursor.execute("PRAGMA foreign_keys = ON;")
        logger.info("Foreign key constraints enabled.")

        # Serialize first-run schema creation across workers.
        cursor.execute("BEGIN IMMEDIATE")
        cursor.execute('''CREATE TABLE IF NOT EXISTS texts (
                id TEXT PRIMARY KEY,
                content TEXT NOT NULL,
                expiry TEXT,
                is_encrypted INTEGER DEFAULT 0
            );''')
        cursor.execute('''CREATE TABLE IF NOT EXISTS rate_limit_events (
                bucket TEXT NOT NULL,
                created_at TEXT NOT NULL
            );''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_rate_limit_events_bucket_time ON rate_limit_events (bucket, created_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_rate_limit_events_time ON rate_limit_events (created_at)')
        cursor.execute('''CREATE TABLE IF NOT EXISTS rate_limit_blocks (
                bucket TEXT PRIMARY KEY,
                blocked_at TEXT NOT NULL
            );''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_rate_limit_blocks_time ON rate_limit_blocks (blocked_at)')

        columns = {row['name'] for row in cursor.execute("PRAGMA table_info(texts)").fetchall()}
        if 'kdf_salt' not in columns:
            cursor.execute('ALTER TABLE texts ADD COLUMN kdf_salt TEXT')

        # Verify table creation
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='texts';")
        if cursor.fetchone():
            db.commit()
            logger.info("Database initialized successfully.")
        else:
            logger.error("Table creation failed - table not found after creation attempt!")
            raise RuntimeError("Table creation verification failed")

    except sqlite3.Error as e:
        logger.error(f"SQLite error during database initialization: {e}")
        raise
    except Exception as e:
        logger.error(f"Unexpected error during database initialization: {e}")
        raise

def store_text(url_name, text, expiry_time, is_encrypted=False, kdf_salt=None):
    """Store text in the database, with optional encryption if a password is provided.

    Parameters:
        url_name (str): The identifier for the text.
        text (str): The text to store.
        expiry_time (str): The expiration time for the text in '%Y-%m-%d %H:%M:%S.%f' format.
        is_encrypted (bool, optional): Whether the text is encrypted. Defaults to False.
    """
    db = get_db()
    db.execute('INSERT INTO texts (id, content, expiry, is_encrypted, kdf_salt) VALUES (?, ?, ?, ?, ?)', (url_name, text, expiry_time, int(is_encrypted), kdf_salt))
    db.commit()

def fetch_text(url_name, password=None):
    """Fetch text from the database if it exists and has not expired.
    If the text is encrypted, decrypt it using the provided password.

    Parameters:
        url_name (str): The identifier for the text.
        password (str, optional): The password for decryption if the text is encrypted.

    Returns:
        tuple or dict: If the text is found and not expired, returns (text, expiry_time).
        If the text is encrypted and no password is provided, or if the password is invalid, 
        returns a dict with an 'error' key.
        If the text is not found or has expired, returns None.
    """
    db = get_db()
    row = db.execute('SELECT content, expiry, is_encrypted, kdf_salt FROM texts WHERE id = ?', (url_name,)).fetchone()
    if row:
        try:
            expiry_time = parse_expiry(row['expiry'])
        except (TypeError, ValueError):
            return None
        if datetime.now(timezone.utc) < expiry_time:
            content = row['content']
            if row['is_encrypted']:
                if not password:
                    return {"error": "Password required!"}
                try:
                    return decrypt_text(content, password, row['kdf_salt']), expiry_time
                except Exception:
                    return {"error": "Invalid password!"}
            return content, expiry_time
    return None

def delete_texts_matching_expiry_snapshot(db, expired_rows):
    """Delete only the same expired rows seen by the cleanup scan."""
    if expired_rows:
        db.executemany('DELETE FROM texts WHERE id = ? AND expiry IS ?', expired_rows)


def delete_expired_texts():
    """Delete expired texts from the database.
    """
    with app.app_context():
        db = get_db()
        now = datetime.now(timezone.utc)
        rows = db.execute('SELECT id, expiry FROM texts').fetchall()
        expired_ids = []
        for row in rows:
            try:
                is_expired = parse_expiry(row['expiry']) <= now
            except (TypeError, ValueError):
                is_expired = True
            if is_expired:
                expired_ids.append((row['id'], row['expiry']))
        if expired_ids:
            delete_texts_matching_expiry_snapshot(db, expired_ids)
            logger.info("Removed %d expired or invalid text rows", len(expired_ids))

        max_window_minutes = max(app.config['RATE_LIMIT_DURATION'], app.config['READ_RATE_LIMIT_DURATION'])
        event_cutoff = (now - timedelta(minutes=max_window_minutes)).strftime('%Y-%m-%d %H:%M:%S.%f')
        block_cutoff = (now - timedelta(minutes=app.config['COOLDOWN_PERIOD'])).strftime('%Y-%m-%d %H:%M:%S.%f')
        db.execute('DELETE FROM rate_limit_events WHERE created_at < ?', (event_cutoff,))
        db.execute('DELETE FROM rate_limit_blocks WHERE blocked_at < ?', (block_cutoff,))
        db.commit()

# Encryption Functions
def encrypt_text(text, password):
    """Encrypt text using a password.

    Parameters:
        text (str): The text to encrypt.
        password (str): The password to use for encryption.

    Returns:
        str: The encrypted text.
    """
    salt = os.urandom(16)
    key = derive_key_from_password(password, salt)
    fernet = Fernet(key)
    return fernet.encrypt(text.encode()).decode(), base64.urlsafe_b64encode(salt).decode()

def decrypt_text(encrypted_text, password, salt=None):
    """Decrypt text using a password.

    Parameters:
        encrypted_text (str): The encrypted text to decrypt.
        password (str): The password to use for decryption.

    Returns:
        str: The decrypted text.
    """
    key = derive_key_from_password(password, base64.urlsafe_b64decode(salt) if salt else None)
    fernet = Fernet(key)
    return fernet.decrypt(encrypted_text.encode()).decode()

def derive_key_from_password(password, salt=None):
    """Derive a cryptographic key from a password.

    Parameters:
        password (str): The password to derive the key from.

    Returns:
        bytes: The derived key.
    """
    if salt is None:  # Existing rows use the original derivation.
        key = hashlib.sha256(password.encode('utf-8')).digest()
    else:
        key = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return base64.urlsafe_b64encode(key)

def parse_expiry(value):
    """Read ISO timestamps and the legacy naive timestamp format."""
    if not isinstance(value, str):
        raise ValueError("Invalid expiry timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        parsed = datetime.strptime(value, '%Y-%m-%d %H:%M:%S.%f')
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)

# Rate Limiting
def is_rate_limited(bucket, limit=None, duration=None):
    """Check if the user with the given IP address is rate-limited.

    Parameters:
        bucket (str): The client, endpoint, and method rate-limit bucket.

    Returns:
        bool: True if the user is rate-limited, False otherwise.
    """
    now = datetime.now(timezone.utc)
    limit = limit or app.config['RATE_LIMIT']
    duration = duration or app.config['RATE_LIMIT_DURATION']
    now_text = now.strftime('%Y-%m-%d %H:%M:%S.%f')
    cutoff = (now - timedelta(minutes=duration)).strftime('%Y-%m-%d %H:%M:%S.%f')
    blocked_cutoff = (now - timedelta(minutes=app.config['COOLDOWN_PERIOD'])).strftime('%Y-%m-%d %H:%M:%S.%f')
    db = get_db()
    db.execute('BEGIN IMMEDIATE')
    db.execute('DELETE FROM rate_limit_events WHERE bucket = ? AND created_at < ?', (bucket, cutoff))
    block = db.execute('SELECT blocked_at FROM rate_limit_blocks WHERE bucket = ?', (bucket,)).fetchone()
    if block:
        if block['blocked_at'] >= blocked_cutoff:
            db.commit()
            return True
        db.execute('DELETE FROM rate_limit_blocks WHERE bucket = ?', (bucket,))

    count = db.execute('SELECT COUNT(*) FROM rate_limit_events WHERE bucket = ? AND created_at >= ?', (bucket, cutoff)).fetchone()[0]
    if count >= limit:
        db.execute('INSERT OR REPLACE INTO rate_limit_blocks (bucket, blocked_at) VALUES (?, ?)', (bucket, now_text))
        db.commit()
        return True

    db.execute('INSERT INTO rate_limit_events (bucket, created_at) VALUES (?, ?)', (bucket, now_text))
    db.commit()
    return False

def rate_limit(func):
    """Rate limit decorator to limit the number of requests from a single IP address.
    """
    @wraps(func)
    def wrapper(*args, **kwargs):
        ip = request.remote_addr or 'unknown'
        is_read = request.method == 'GET'
        limit = app.config['READ_RATE_LIMIT'] if is_read else app.config['RATE_LIMIT']
        duration = app.config['READ_RATE_LIMIT_DURATION'] if is_read else app.config['RATE_LIMIT_DURATION']
        bucket = f'{ip}:{request.endpoint}:{request.method}'
        if is_rate_limited(bucket, limit, duration):
            return jsonify({"error": "Too many requests. Please try again later"}), 429
        return func(*args, **kwargs)
    return wrapper

# Helper Functions
def get_expiry_time(expiry_option):
    """Return an expiry timestamp for durations such as '90 minutes' or '1d 2h'."""
    value = (expiry_option or '').strip().lower()
    token_pattern = re.compile(r'(\d+)\s*(days?|d|hours?|hrs?|h|minutes?|mins?|m)')
    matches = list(token_pattern.finditer(value))
    if not matches:
        raise ValueError("Invalid expiry option")

    duration_seconds = 0
    position = 0
    unit_seconds = {
        'd': 86400, 'day': 86400, 'days': 86400,
        'h': 3600, 'hr': 3600, 'hrs': 3600, 'hour': 3600, 'hours': 3600,
        'm': 60, 'min': 60, 'mins': 60, 'minute': 60, 'minutes': 60,
    }
    for match in matches:
        if value[position:match.start()].strip(' ,'):
            raise ValueError("Invalid expiry option")
        duration_seconds += int(match.group(1)) * unit_seconds[match.group(2)]
        position = match.end()
    if value[position:].strip(' ,') or duration_seconds < 60 or duration_seconds > 7 * 86400:
        raise ValueError("Expiry must be between 1 minute and 7 days")

    expiry_time = datetime.now(timezone.utc) + timedelta(seconds=duration_seconds)
    return expiry_time.strftime('%Y-%m-%d %H:%M:%S.%f')

def validate_password(session, request):
    """Validate the password from the session or request form.

    Parameters:
        session (flask.session): The Flask session object.
        request (flask.request): The Flask request object.

    Returns:
        str: The validated password.
    """
    return request.form.get('password', '').strip()

# Request Handlers
@app.before_request
def ensure_db_initialized():
    """Ensure the database is initialized before each request if needed.
    """
    global db_initialized
    if not db_initialized:
        with app.app_context():
            logger.debug("Running late database initialization...")
            init_db()
        db_initialized = True

@app.route('/', methods=['GET', 'POST'])
@rate_limit
def index():
    if request.method == 'POST':
        text = request.form.get('text', '')
        url_name = request.form.get('url_name', '').strip()
        expiry_option = request.form.get('expiry_option')
        password = request.form.get('password', '').strip()

        if not text or len(text) > 6000:
            return jsonify({"error": "Invalid text!"}), 400

        if url_name:
            if not re.match("^[a-zA-Z0-9_-]*$", url_name) or len(url_name) < 3 or len(url_name) > 40:
                return jsonify({"error": "Invalid URL name! Must be 3-40 characters, consisting of letters, numbers, underscores, and hyphens."}), 400
        else:
            url_name = uuid.uuid4().hex[:12]

        if password and len(password) < 12:
            return jsonify({"error": "Password must be at least 12 characters long."}), 400
        if len(password) > 1024:
            return jsonify({"error": "Password must be 1024 characters or fewer."}), 400

        try:
            expiry_time = get_expiry_time(expiry_option)
        except ValueError:
            return jsonify({"error": "Enter a duration like 10m, 90 minutes, or 2h 30m. The allowed range is 1 minute to 7 days."}), 400

        is_encrypted = False
        kdf_salt = None
        if password:
            text, kdf_salt = encrypt_text(text, password)
            is_encrypted = True
        try:
            db = get_db()
            db.execute('BEGIN IMMEDIATE')
            # An expired row may still exist until the periodic cleanup runs.
            db.execute('DELETE FROM texts WHERE id = ? AND expiry < ?',
                       (url_name, datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S.%f')))
            for attempt in range(5):
                try:
                    db.execute('INSERT INTO texts (id, content, expiry, is_encrypted, kdf_salt) VALUES (?, ?, ?, ?, ?)',
                               (url_name, text, expiry_time, int(is_encrypted), kdf_salt))
                    break
                except sqlite3.IntegrityError:
                    if request.form.get('url_name', '').strip() or attempt == 4:
                        raise
                    url_name = uuid.uuid4().hex[:12]
            db.commit()
        except sqlite3.IntegrityError:
            get_db().rollback()
            return jsonify({"error": "URL name already taken!"}), 400

        return jsonify({"url": url_for('show_text', url_name=url_name)}), 200

    return render_template('index.html')

@app.route('/<url_name>', methods=['GET', 'POST'])
@rate_limit
def show_text(url_name):
    password = validate_password(session, request)
    result = fetch_text(url_name, password)

    if isinstance(result, dict) and 'error' in result:
        if result['error'] == "Password required!":
            return render_template('password_prompt.html', url_name=url_name)
        else:
            return render_template('password_prompt.html', url_name=url_name, error=result['error'])

    if result:
        text, expiry_time = result
        remaining_time = (expiry_time - datetime.now(timezone.utc)).total_seconds()
        response = make_response(render_template('shared_text.html', text=text, url_name=url_name, remaining_time=remaining_time))
        response.headers['Cache-Control'] = 'no-store, private'
        return response
    else:
        return render_template('404.html'), 404

@app.route('/text/<url_name>', methods=['GET'])
@rate_limit
def get_text(url_name):
    password = request.headers.get('pswd')
    result = fetch_text(url_name, password)

    if isinstance(result, dict):
        return jsonify(result), 403 if 'password' in result.get('error', '').lower() else 404

    if result:
        text, expiry_time = result
        return text, 200, {'Content-Type': 'text/plain', 'Cache-Control': 'no-store, private'}

    return "Text not found or expired", 404

@app.route('/static/<path:filename>')
def static_files(filename):
    return app.send_static_file(filename)

@app.route('/robots.txt')
def robots_txt():
    return send_from_directory('static/files', 'robots.txt', mimetype='text/plain')

@app.route('/sitemap.xml')
def sitemap():
    return send_from_directory('static/files', 'sitemap.xml', mimetype='text/plain')

# Error Handlers
@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(Exception)
def handle_exception(e):
    if isinstance(e, HTTPException):
        return e
    logger.exception("Unhandled application exception")
    return jsonify({"error": "An unexpected error occurred. Please try again."}), 500

if __name__ == '__main__':
    with app.app_context():
        init_db()
    scheduler = BackgroundScheduler()
    scheduler.add_job(func=delete_expired_texts, trigger="interval", minutes=1)
    scheduler.start()
    try:
        app.run(debug=False)
    finally:
        scheduler.shutdown(wait=False)
