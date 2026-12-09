from flask import Flask, request, jsonify, session, send_from_directory, g
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timezone, timedelta
import ipaddress
import hashlib
import hmac
import secrets
import socket
import threading
import time
import requests
import os
import re
import sqlite3
import urllib.parse
from functools import wraps

from sqlalchemy import event, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from werkzeug.middleware.proxy_fix import ProxyFix

from secret_store import (
    SecretStoreError,
    build_store,
    mask_endpoint,
    mask_token,
)

# The Svelte UI is built into static files (see frontend/). In Docker they live in
# /app/frontend_dist; for local dev run `npm run build` in frontend/ to create frontend/dist.
_here = os.path.dirname(os.path.abspath(__file__))
UI_DIR = next(
    (d for d in (os.path.join(_here, 'frontend_dist'), os.path.join(_here, 'frontend', 'dist'))
     if os.path.isfile(os.path.join(d, 'index.html'))),
    None,
)
APP_VERSION = os.getenv('HUBRISE_VERSION', '2.1.1')

# static_url_path='' serves /assets/* and /favicon.svg straight from the build output.
app = Flask(__name__, static_folder=UI_DIR, static_url_path='')
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_NAME='hubrise_session',
    SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE', '').lower() in ('1', 'true', 'yes', 'on'),
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    MAX_CONTENT_LENGTH=int(os.getenv('MAX_CONTENT_LENGTH', str(1024 * 1024))),
)
if os.getenv('TRUST_PROXY', '').lower() in ('1', 'true', 'yes', 'on'):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Configuration
# Support environment variable for database path
db_path = os.getenv('DATABASE_PATH', 'sqlite:///github_monitor.db')
if not db_path.startswith('sqlite:///'):
    db_path = f'sqlite:///{db_path}'
app.config['SQLALCHEMY_DATABASE_URI'] = db_path
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Shared Telegram Bot Configuration
app.config['TELEGRAM_BOT_TOKEN'] = os.getenv('TELEGRAM_BOT_TOKEN')
app.config['TELEGRAM_BOT_USERNAME'] = (os.getenv('TELEGRAM_BOT_USERNAME') or 'hubrise_bot').lstrip('@')

# Keep sessions valid across restarts: use an explicit key when provided, otherwise persist
# a generated key next to the SQLite database (which is usually a mounted volume).
def _database_directory():
    raw = os.getenv('DATABASE_PATH', 'github_monitor.db')
    if raw.startswith('sqlite:///'):
        path = raw[len('sqlite:///'):]
    elif raw.startswith('sqlite://'):
        path = raw[len('sqlite://'):]
    else:
        path = raw
    if not path or path == ':memory:':
        return _here
    return os.path.dirname(os.path.abspath(path)) or _here


_scheduler_lock_handle = None


def _acquire_scheduler_lock():
    """Only one process may run the poller/outbox, even behind multiple WSGI workers."""
    global _scheduler_lock_handle
    path = os.path.join(_database_directory(), '.hubrise_scheduler.lock')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    handle = open(path, 'a+', encoding='utf-8')
    try:
        import fcntl
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except ImportError:
        pass  # Windows/dev: one process is the normal deployment.
    except OSError:
        handle.close()
        return False
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()))
    handle.flush()
    _scheduler_lock_handle = handle
    return True


def _load_secret_key():
    configured = os.getenv('SECRET_KEY')
    if configured:
        return configured
    directory = _database_directory()
    path = os.path.join(directory, '.hubrise_secret')
    try:
        if os.path.isfile(path):
            with open(path, 'r', encoding='utf-8') as fh:
                saved = fh.read().strip()
            if saved:
                return saved
        key = secrets.token_hex(32)
        os.makedirs(directory, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            with open(path, 'r', encoding='utf-8') as fh:
                saved = fh.read().strip()
            return saved or secrets.token_hex(32)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(key)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return key
    except OSError as exc:
        print(f"Warning: could not persist a session secret at {path}: {exc}")
        return secrets.token_hex(32)


app.config['SECRET_KEY'] = _load_secret_key()
secret_store = build_store(_database_directory())

db = SQLAlchemy(app)


@event.listens_for(Engine, 'connect')
def _sqlite_connection_pragmas(dbapi_connection, _connection_record):
    """Make SQLite safe for a web process plus background pollers."""
    if not isinstance(dbapi_connection, sqlite3.Connection):
        return
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute('PRAGMA foreign_keys=ON')
        cursor.execute('PRAGMA busy_timeout=5000')
        cursor.execute('PRAGMA journal_mode=WAL')
        cursor.execute('PRAGMA synchronous=NORMAL')
    finally:
        cursor.close()


# ── Shared helpers ─────────────────────────────────────────────────────────────
_ALLOW_PRIVATE_ENDPOINTS = os.getenv('ALLOW_PRIVATE_ENDPOINTS', '').lower() in ('1', 'true', 'yes', 'on')

# Apprise schemes that open an HTTP(S)-style connection to the host in the URL. Other
# schemes (discord://, tgram://, mailto://…) use opaque hosts/tokens rather than DNS.
_WEB_ENDPOINT_SCHEMES = {
    'http', 'https', 'json', 'jsons', 'xml', 'xmls', 'form', 'forms', 'webhook', 'webhooks',
    'apprise', 'apprises', 'ntfy', 'ntfys', 'gotify', 'gotifys', 'matrix', 'matrixs',
    'mattermost', 'mmost', 'mmosts', 'rocketchat', 'rocket', 'rockets', 'zulip',
    'hassio', 'hassios', 'ncloud', 'nclouds',
    'mqtt', 'mqtts',
}
# Transports that execute or signal local processes instead of making a network request.
_LOCAL_ENDPOINT_SCHEMES = {'file', 'dbus', 'gnome', 'macosx', 'windows'}


def _utcnow_naive():
    """SQLite stores naive datetimes, so internal UTC values stay naive."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _as_naive_utc(value):
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _parse_release_time(value):
    """Parse a platform's ISO-8601 release timestamp into naive UTC."""
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
    except ValueError:
        return None
    return _as_naive_utc(parsed)


def _json_dict():
    """Return a JSON object body, or None for missing/null/array/invalid bodies."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


_USERNAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{2,79}$')
_RATE_LOCK = threading.Lock()
_RATE_EVENTS = {}


def _rate_limited(action, limit, window_seconds, key=None):
    """Small per-process limiter for unauthenticated/expensive actions."""
    now = time.monotonic()
    key = (action, key or request.remote_addr or 'unknown')
    with _RATE_LOCK:
        events = [stamp for stamp in _RATE_EVENTS.get(key, []) if stamp > now - window_seconds]
        if len(events) >= limit:
            _RATE_EVENTS[key] = events
            return True
        events.append(now)
        _RATE_EVENTS[key] = events
        if len(_RATE_EVENTS) > 5000:
            cutoff = now - max(window_seconds, 60)
            survivors = {k: v for k, v in _RATE_EVENTS.items() if any(stamp > cutoff for stamp in v)}
            _RATE_EVENTS.clear()
            _RATE_EVENTS.update(survivors)
        return False


def _password_error(password):
    if not isinstance(password, str) or not password:
        return 'Password is required'
    if len(password) < 8:
        return 'Password must be at least 8 characters'
    if len(password) > 256:
        return 'Password must be 256 characters or fewer'
    return None


def _issue_session(user):
    session.clear()
    session.permanent = True
    session['user_id'] = user.id
    session['sv'] = user.session_version or 0
    session['csrf_token'] = secrets.token_urlsafe(32)


@app.before_request
def _csrf_protect():
    if request.method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
        return None
    if not request.path.startswith('/api/'):
        return None
    if request.path in ('/api/login', '/api/register', '/api/logout'):
        return None
    if not session.get('user_id'):
        return None
    expected = session.get('csrf_token')
    supplied = request.headers.get('X-CSRF-Token', '')
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        return jsonify({'error': 'Invalid or missing CSRF token'}), 403
    return None


@app.after_request
def _security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'same-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'",
    )
    if app.config.get('SESSION_COOKIE_SECURE'):
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    if request.path.startswith('/api/') or request.path == '/':
        response.headers['Cache-Control'] = 'no-store'
    return response


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({'error': 'Request body is too large'}), 413


@app.errorhandler(404)
def not_found(_error):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Not found'}), 404
    return _error


@app.errorhandler(405)
def method_not_allowed(_error):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Method not allowed'}), 405
    return _error


@app.errorhandler(500)
def server_error(_error):
    db.session.rollback()
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Internal server error'}), 500
    return 'Internal server error', 500


def _host_is_safe(host):
    """Reject loopback, private and link-local targets unless explicitly allowed."""
    if _ALLOW_PRIVATE_ENDPOINTS:
        return True
    host = (host or '').strip().lower().strip('[]')
    if not host:
        return False
    if host in ('localhost', 'localhost.localdomain') or host.endswith('.local'):
        return False
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, ValueError):
        return False
    if not infos:
        return False
    for info in infos:
        address = str(info[4][0]).split('%', 1)[0]
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return False
        if not parsed.is_global or parsed.is_multicast:
            return False
    return True


def _web_url_is_safe(url):
    """SSRF guard for Apprise endpoints. Rejects local transports and private hosts."""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    scheme = (parsed.scheme or '').lower()
    if scheme in _LOCAL_ENDPOINT_SCHEMES:
        return False
    host = parsed.hostname
    if scheme in _WEB_ENDPOINT_SCHEMES:
        return bool(host) and _host_is_safe(host)
    # Opaque Apprise hosts (webhook IDs, bot tokens) have no dot; hostnames and IPs do.
    if host and ('.' in host or ':' in host or host.lower() == 'localhost'):
        return _host_is_safe(host)
    return True


# Telegram rejects messages longer than this; Apprise prepends the title too.
_TELEGRAM_BODY_LIMIT = 4096
_TELEGRAM_TITLE_RESERVE = 120


def _telegram_escape(text):
    """Escape only what Telegram's HTML parser needs (&, <, >).

    ``html.escape(quote=True)`` emits numeric entities such as ``&#x27;`` for
    apostrophes, which Telegram does not understand; quotes need no escaping.
    """
    return (str(text).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;'))

# Database Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    # Bumped whenever credentials/privileges change so old session cookies stop working.
    session_version = db.Column(db.Integer, default=0, nullable=False)
    theme = db.Column(db.String(12), default='system', nullable=False)
    hour24 = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=_utcnow_naive)
    repositories = db.relationship('Repository', backref='user', lazy=True, cascade='all, delete-orphan')
    apprise_endpoints = db.relationship('AppriseEndpoint', backref='user', lazy=True, cascade='all, delete-orphan')
    deliveries = db.relationship('NotificationDelivery', backref='user', lazy=True, cascade='all, delete-orphan')


repository_endpoints = db.Table(
    'repository_endpoint',
    db.Column('repository_id', db.Integer, db.ForeignKey('repository.id', ondelete='CASCADE'), primary_key=True),
    db.Column('endpoint_id', db.Integer, db.ForeignKey('apprise_endpoint.id', ondelete='CASCADE'), primary_key=True),
)


class Repository(db.Model):
    __table_args__ = (
        db.Index('ix_repository_user', 'user_id'),
        db.Index('ix_repository_due', 'next_check_at'),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    repo_url = db.Column(db.String(500), nullable=False)
    repo_owner = db.Column(db.String(200), nullable=False)
    repo_name = db.Column(db.String(200), nullable=False)
    platform = db.Column(db.String(20), default='github', nullable=False)
    instance_url = db.Column(db.String(500))
    latest_release = db.Column(db.String(255))
    latest_release_url = db.Column(db.String(500))
    latest_release_published_at = db.Column(db.DateTime)
    latest_release_body = db.Column(db.Text)
    notify_pre_releases = db.Column(db.Boolean, default=False, nullable=False)
    # all = every endpoint; selected = only linked endpoints; none = no notifications
    notify_mode = db.Column(db.String(10), default='all', nullable=False)
    initialized = db.Column(db.Boolean, default=False, nullable=False)
    last_checked = db.Column(db.DateTime)
    last_check_ok = db.Column(db.Boolean)
    last_error = db.Column(db.Text)
    last_error_at = db.Column(db.DateTime)
    consecutive_failures = db.Column(db.Integer, default=0, nullable=False)
    next_check_at = db.Column(db.DateTime)
    check_interval_minutes = db.Column(db.Integer)
    added_at = db.Column(db.DateTime, default=_utcnow_naive)
    endpoints = db.relationship(
        'AppriseEndpoint', secondary=repository_endpoints, lazy='selectin',
        backref=db.backref('repositories', lazy='selectin'),
    )


class AppriseEndpoint(db.Model):
    __table_args__ = (db.Index('ix_endpoint_user', 'user_id'),)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    # Encrypted at rest (enc:v1:...); never returned in plaintext by the API.
    endpoint = db.Column(db.Text, nullable=False)
    name = db.Column(db.String(100))
    added_at = db.Column(db.DateTime, default=_utcnow_naive)


class Config(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True, nullable=False)
    value = db.Column(db.String(500))


class PlatformToken(db.Model):
    __tablename__ = 'github_token'
    __table_args__ = (db.Index('ix_token_platform_instance', 'platform', 'instance_url'),)

    id = db.Column(db.Integer, primary_key=True)
    platform = db.Column(db.String(20), nullable=False, default='github')
    # Encrypted at rest (enc:v1:...).
    token = db.Column(db.Text, nullable=False)
    label = db.Column(db.String(100))
    instance_url = db.Column(db.String(500))
    last_used = db.Column(db.DateTime)
    rate_limit_remaining = db.Column(db.Integer, default=60)
    rate_limit_reset = db.Column(db.DateTime)


class NotificationDelivery(db.Model):
    __table_args__ = (
        db.Index('ix_delivery_user_created', 'user_id', 'created_at'),
        db.Index('ix_delivery_due', 'status', 'next_attempt_at'),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    repo_id = db.Column(db.Integer, db.ForeignKey('repository.id', ondelete='CASCADE'))
    endpoint_id = db.Column(db.Integer, db.ForeignKey('apprise_endpoint.id', ondelete='SET NULL'))
    dedupe_key = db.Column(db.String(300), unique=True, nullable=False)
    repo_name = db.Column(db.String(300))
    endpoint_name = db.Column(db.String(100))
    release_tag = db.Column(db.String(255))
    release_url = db.Column(db.String(500))
    title = db.Column(db.String(500))
    body = db.Column(db.Text)
    body_format = db.Column(db.String(20), default='text')
    status = db.Column(db.String(12), default='pending', nullable=False)
    attempts = db.Column(db.Integer, default=0, nullable=False)
    next_attempt_at = db.Column(db.DateTime)
    last_error = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=_utcnow_naive)
    sent_at = db.Column(db.DateTime)


class PollRun(db.Model):
    __table_args__ = (db.Index('ix_poll_started', 'started_at'),)

    id = db.Column(db.Integer, primary_key=True)
    started_at = db.Column(db.DateTime, default=_utcnow_naive)
    finished_at = db.Column(db.DateTime)
    status = db.Column(db.String(12), default='running', nullable=False)
    repos_checked = db.Column(db.Integer, default=0, nullable=False)
    releases_found = db.Column(db.Integer, default=0, nullable=False)
    notifications_queued = db.Column(db.Integer, default=0, nullable=False)
    error = db.Column(db.Text)

# GitHub API Handler
def _decrypt_token_record(record):
    try:
        return secret_store.decrypt(record.token)
    except SecretStoreError as exc:
        print(f"Skipping unreadable {record.platform} token #{record.id}: {exc}")
        return None


def _use_token_record(record):
    plaintext = _decrypt_token_record(record)
    if plaintext:
        record.last_used = _utcnow_naive()
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
    return plaintext


def _safe_mask_endpoint(value):
    try:
        return mask_endpoint(secret_store.decrypt(value))
    except SecretStoreError:
        return 'unreadable secret'


def _find_token_record(plaintext, platform=None):
    """Find an encrypted token row without ever storing the plaintext in the DB."""
    query = PlatformToken.query
    if platform:
        query = query.filter_by(platform=platform)
    for record in query.all():
        if _decrypt_token_record(record) == plaintext:
            return record
    return None


class GitHubAPI:
    def __init__(self):
        self.current_token_index = 0
        self.last_error = None

    def get_token(self):
        tokens = PlatformToken.query.filter_by(platform='github').all()
        if not tokens:
            return None

        # Find token with available rate limit
        now = _utcnow_naive()
        for i in range(len(tokens)):
            idx = (self.current_token_index + i) % len(tokens)
            token = tokens[idx]
            reset_at = _as_naive_utc(token.rate_limit_reset)
            if (token.rate_limit_remaining or 0) > 0 or (reset_at and reset_at < now):
                self.current_token_index = idx
                return _use_token_record(token)

        return None

    
    def _fetch_json(self, url, token=None):
        headers = {'Authorization': f'token {token}'} if token else {}
        try:
            resp = requests.get(url, headers=headers, timeout=30, allow_redirects=False)
        except requests.exceptions.Timeout:
            self.last_error = 'request timed out'
            return None
        except requests.exceptions.RequestException as exc:
            self.last_error = f'network error: {str(exc)[:160]}'
            return None
        self._update_rate_limit(token, resp)
        if resp.status_code == 200:
            try:
                self.last_error = None
                return resp.json()
            except ValueError:
                self.last_error = 'API returned invalid JSON'
                return None
        if resp.status_code == 404:
            self.last_error = None  # a repository with no releases is not an error
            return None
        if 300 <= resp.status_code < 400:
            self.last_error = f'HTTP {resp.status_code} redirect blocked'
        else:
            self.last_error = f'HTTP {resp.status_code}'
        return None

    def get_latest_release(self, owner, repo, include_prereleases=False):
        self.last_error = None
        if include_prereleases:
            return self._get_latest_release_with_prereleases(owner, repo)

        url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
        token = self.get_token()
        data = self._fetch_json(url, token)
        if data is None and token and self.last_error and ('HTTP 401' in self.last_error or 'HTTP 403' in self.last_error):
            data = self._fetch_json(url, None)
        if data is None:
            if self.last_error:
                print(f"Error fetching release for {owner}/{repo}: {self.last_error}")
            return None
        return {
            'tag_name': data.get('tag_name'),
            'html_url': data.get('html_url'),
            'name': data.get('name'),
            'body': data.get('body', ''),
            'published_at': data.get('published_at'),
            'prerelease': data.get('prerelease', False)
        }

    def _get_latest_release_with_prereleases(self, owner, repo):
        """Fetch the newest release, including pre-releases."""
        token = self.get_token()
        releases = []
        for page in range(1, 4):
            url = f"https://api.github.com/repos/{owner}/{repo}/releases?per_page=100&page={page}"
            page_data = self._fetch_json(url, token)
            if page_data is None and token and self.last_error and ('HTTP 401' in self.last_error or 'HTTP 403' in self.last_error):
                token = None
                page_data = self._fetch_json(url, None)
            if not isinstance(page_data, list) or not page_data:
                break
            releases.extend(page_data)
            if len(page_data) < 100:
                break
        if not releases:
            if self.last_error:
                print(f"Error fetching releases for {owner}/{repo}: {self.last_error}")
            return None
        releases = [release for release in releases if not release.get('draft')]
        if not releases:
            return None
        data = releases[0]
        return {
            'tag_name': data.get('tag_name'),
            'html_url': data.get('html_url'),
            'name': data.get('name'),
            'body': data.get('body') or '',
            'published_at': data.get('published_at'),
            'prerelease': data.get('prerelease', False)
        }

    
    def _update_rate_limit(self, token, resp):
        """Update rate limit info for the given token."""
        if token:
            remaining = resp.headers.get('X-RateLimit-Remaining')
            reset = resp.headers.get('X-RateLimit-Reset')
            if remaining:
                token_obj = _find_token_record(token)
                if token_obj:
                    try:
                        token_obj.rate_limit_remaining = max(0, int(remaining))
                    except (TypeError, ValueError):
                        return
                    if reset:
                        try:
                            token_obj.rate_limit_reset = datetime.fromtimestamp(int(reset), tz=timezone.utc).replace(tzinfo=None)
                        except (TypeError, ValueError, OSError):
                            pass
                    db.session.commit()

    def test_token(self, token):
        """Test if a GitHub token is valid by making a simple API call."""
        url = "https://api.github.com/rate_limit"
        headers = {'Authorization': f'token {token}'}
        try:
            resp = requests.get(url, headers=headers, timeout=10, allow_redirects=False)
            return resp.status_code == 200
        except requests.exceptions.RequestException:
            return False

github_api = GitHubAPI()


class GitLabAPI:
    """Handler for GitLab Releases API (supports gitlab.com and self-hosted instances)."""

    def __init__(self):
        self.current_token_index = 0
        self.last_error = None

    def get_token(self, instance_url=None):
        # A token is only valid for the instance it was configured for. Global GitLab
        # tokens (instance_url is empty) belong to gitlab.com and are never sent to
        # self-hosted hosts added by other users.
        tokens = [
            token for token in PlatformToken.query.filter_by(platform='gitlab').all()
            if _token_is_for_instance(token, instance_url)
        ]
        if not tokens:
            return None

        now = _utcnow_naive()
        for i in range(len(tokens)):
            idx = (self.current_token_index + i) % len(tokens)
            token = tokens[idx]
            reset_at = _as_naive_utc(token.rate_limit_reset)
            if (token.rate_limit_remaining or 0) > 0 or (reset_at and reset_at < now):
                self.current_token_index = idx
                return _use_token_record(token)

        return None

    def _build_base_url(self, instance_url=None):
        if instance_url:
            return f"https://{instance_url}"
        return "https://gitlab.com"

    def _build_release_html_url(self, project_path, tag_name, instance_url=None):
        base = self._build_base_url(instance_url)
        return f"{base}/{project_path}/-/releases/{urllib.parse.quote(tag_name, safe='')}"

    def _update_rate_limit(self, token, resp):
        if token:
            remaining = resp.headers.get('RateLimit-Remaining')
            reset = resp.headers.get('RateLimit-Reset')
            if remaining:
                token_obj = _find_token_record(token, platform='gitlab')
                if token_obj:
                    try:
                        token_obj.rate_limit_remaining = max(0, int(remaining))
                    except (TypeError, ValueError):
                        return
                    if reset:
                        try:
                            # GitLab's RateLimit-Reset is seconds until the window resets.
                            token_obj.rate_limit_reset = _utcnow_naive() + timedelta(seconds=max(0, int(reset)))
                        except (TypeError, ValueError):
                            pass
                    db.session.commit()

    def _fetch_releases(self, url, headers):
        """Fetch releases from the GitLab API. Returns a list, or None on failure."""
        try:
            resp = requests.get(url, headers=headers, timeout=30, allow_redirects=False)
        except requests.exceptions.Timeout:
            self.last_error = 'request timed out'
            return None
        except requests.exceptions.RequestException as exc:
            self.last_error = f'network error: {str(exc)[:160]}'
            return None
        used_token = headers.get('PRIVATE-TOKEN')
        self._update_rate_limit(used_token, resp)

        if resp.status_code != 200:
            self.last_error = f'HTTP {resp.status_code}'
            return None
        try:
            releases = resp.json()
        except ValueError:
            self.last_error = 'API returned invalid JSON'
            return None
        self.last_error = None
        return releases if isinstance(releases, list) else None

    def _process_releases(self, releases, project_path, include_prereleases, instance_url):
        """Process a list of releases and extract the latest one."""
        if not releases:
            return None

        # Upcoming releases are not shipped yet. GitLab has no prerelease flag, so a
        # conservative tag heuristic provides the best-effort "include pre-releases" behaviour.
        candidates = [release for release in releases if not release.get('upcoming_release')]
        data = None
        for release in candidates:
            is_pre = _tag_is_prerelease(release.get('tag_name'))
            if include_prereleases or not is_pre:
                data = release
                break
        if not data:
            return None

        tag_name = data.get('tag_name', '')
        return {
            'tag_name': tag_name,
            'html_url': self._build_release_html_url(project_path, tag_name, instance_url),
            'name': data.get('name'),
            'body': data.get('description') or '',
            'published_at': data.get('released_at'),
            'prerelease': _tag_is_prerelease(tag_name)
        }

    def get_latest_release(self, project_path, include_prereleases=False, instance_url=None):
        """
        Fetch the latest release for a GitLab project.
        Falls back to unauthenticated request if token is invalid.
        
        Args:
            project_path: URL-encoded project path (e.g., 'owner/project' or 'group/subgroup/project')
            include_prereleases: If True, include pre-releases in the latest check
            instance_url: For self-hosted GitLab instances (e.g., 'gitlab.example.com')
        """
        base_url = self._build_base_url(instance_url)
        encoded_path = urllib.parse.quote(project_path, safe='')
        self.last_error = None

        # GitLab doesn't have a dedicated "latest non-prerelease" endpoint.
        # We always fetch the recent releases list and filter if needed.
        url = f"{base_url}/api/v4/projects/{encoded_path}/releases?per_page=100"

        releases = []
        token = self.get_token(instance_url)
        for page in range(1, 6):
            page_url = f"{url}&page={page}"
            page_releases = self._fetch_releases(page_url, {'PRIVATE-TOKEN': token} if token else {})
            if page_releases is None and token:
                # Wrong/expired token: continue the remaining pages unauthenticated.
                token = None
                page_releases = self._fetch_releases(page_url, {})
            if page_releases is None:
                break
            releases.extend(page_releases)
            if len(page_releases) < 100:
                break

        if not releases:
            if self.last_error:
                print(f"Error fetching release for {project_path}: {self.last_error}")
            return None

        return self._process_releases(releases, project_path, include_prereleases, instance_url)

    def test_token(self, token, instance_url=None):
        """Test if a GitLab token is valid by making a simple API call."""
        base_url = self._build_base_url(instance_url)
        url = f"{base_url}/api/v4/user"
        headers = {'PRIVATE-TOKEN': token}
        try:
            resp = requests.get(url, headers=headers, timeout=10, allow_redirects=False)
            return resp.status_code == 200
        except requests.exceptions.RequestException:
            return False


gitlab_api = GitLabAPI()


# Supported Gitea-compatible platforms and their known public instances
GITEA_COMPATIBLE_PLATFORMS = ('codeberg', 'gitea', 'forgejo')
GITEA_KNOWN_INSTANCES = {
    'codeberg': 'codeberg.org',
    'gitea': 'demo.gitea.com',
    'forgejo': None,
}
GITHUB_HOSTS = ('github.com', 'www.github.com')
GITLAB_HOSTS = ('gitlab.com', 'www.gitlab.com')
CODEBERG_HOSTS = ('codeberg.org', 'www.codeberg.org')
_REPO_SEGMENT_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_PRERELEASE_TAG_RE = re.compile(r'[-.](alpha|beta|rc|pre|preview|dev|nightly|snapshot|canary)([.\-\d]|$)', re.IGNORECASE)


def _tag_is_prerelease(tag):
    """Best-effort prerelease detection for platforms without a prerelease flag."""
    return bool(tag and _PRERELEASE_TAG_RE.search(tag))


def _split_repository_url(repo_url):
    """Return (host, port, raw path parts) for a pasted repository URL. A missing scheme is assumed https."""
    parsed = urllib.parse.urlparse(repo_url if '//' in repo_url else f'https://{repo_url}')
    if (parsed.scheme or '').lower() not in ('http', 'https'):
        raise ValueError('Repository URLs must use http or https')
    if parsed.username or parsed.password:
        raise ValueError('Repository URLs must not contain credentials')
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError('Invalid port in repository URL') from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError('Port must be between 1 and 65535')
    parts = [part for part in parsed.path.strip('/').split('/') if part]
    return (parsed.hostname or '').lower(), port, parts


def _clean_repo_path(parts, stop_at_dash=False):
    """Decode, validate and trim a repository path. Returns None when it is unsafe."""
    if stop_at_dash and '-' in parts:
        parts = parts[:parts.index('-')]
    cleaned = []
    for index, part in enumerate(parts):
        text = urllib.parse.unquote(part)
        if index == len(parts) - 1 and text.endswith('.git'):
            text = text[:-4]
        if text in ('', '.', '..') or '/' in text or '\\' in text:
            return None
        if not _REPO_SEGMENT_RE.match(text):
            return None
        cleaned.append(text)
    return cleaned or None


def _authority(host, port=None):
    """Host[:port] suitable for an instance URL, bracketing IPv6 literals."""
    if not port or port == 443:
        return host
    if ':' in host:
        return f'[{host}]:{port}'
    return f'{host}:{port}'


def _instance_for(platform, host, port=None):
    """Return the instance_url to store for a repository or token host."""
    if platform == 'github':
        return None
    if platform == 'gitlab' and host in GITLAB_HOSTS and port in (None, 443):
        return None
    if platform == 'codeberg' and host in CODEBERG_HOSTS and port in (None, 443):
        return None
    return _authority(host, port)


def _token_is_for_instance(token, instance_url):
    return (token.instance_url or '') == (instance_url or '')


class GiteaCompatibleAPI:
    """Handler for Gitea-compatible Releases API (Codeberg, Gitea, Forgejo).
    All three share the same API structure at /api/v1/.
    Supports self-hosted instances."""

    def __init__(self):
        self.current_token_index = 0
        self.last_error = None

    def get_token(self, platform, instance_url=None):
        """Get a token for the specific Gitea-compatible platform and instance.

        Tokens are never borrowed across instances: a token configured for one host is
        not sent to a different (possibly user-supplied) host.
        """
        tokens = [
            token for token in PlatformToken.query.filter_by(platform=platform).all()
            if _token_is_for_instance(token, instance_url)
        ]
        if not tokens:
            return None

        now = _utcnow_naive()
        for i in range(len(tokens)):
            idx = (self.current_token_index + i) % len(tokens)
            token = tokens[idx]
            reset_at = _as_naive_utc(token.rate_limit_reset)
            if (token.rate_limit_remaining or 0) > 0 or (reset_at and reset_at < now):
                self.current_token_index = idx
                return _use_token_record(token)

        return None

    def _build_base_url(self, platform, instance_url=None):
        """Build the base URL for the platform."""
        if instance_url:
            return f"https://{instance_url}"
        known = GITEA_KNOWN_INSTANCES.get(platform)
        if known:
            return f"https://{known}"
        raise ValueError(f"No instance URL provided for platform '{platform}'")

    def _build_release_html_url(self, owner, repo, tag_name, base_url):
        """Build the HTML URL for a release."""
        return f"{base_url}/{owner}/{repo}/releases/tag/{urllib.parse.quote(tag_name, safe='')}"

    def _update_rate_limit(self, token, resp):
        """Update rate limit info for the given token."""
        if token:
            remaining = resp.headers.get('X-RateLimit-Remaining')
            reset = resp.headers.get('X-RateLimit-Reset')
            if remaining:
                token_obj = _find_token_record(token)
                if token_obj:
                    try:
                        token_obj.rate_limit_remaining = max(0, int(remaining))
                    except (TypeError, ValueError):
                        return
                    if reset:
                        try:
                            token_obj.rate_limit_reset = datetime.fromtimestamp(int(reset), tz=timezone.utc).replace(tzinfo=None)
                        except (TypeError, ValueError, OSError):
                            pass
                    db.session.commit()

    def _fetch_releases(self, url, headers):
        """Fetch releases from the API. Returns list of releases or None."""
        try:
            resp = requests.get(url, headers=headers, timeout=30, allow_redirects=False)
        except requests.exceptions.Timeout:
            self.last_error = 'request timed out'
            return None
        except requests.exceptions.RequestException as exc:
            self.last_error = f'network error: {str(exc)[:160]}'
            return None
        token = headers.get('Authorization', '').replace('token ', '')
        self._update_rate_limit(token, resp)

        if resp.status_code != 200:
            self.last_error = f'HTTP {resp.status_code}'
            return None
        try:
            releases = resp.json()
        except ValueError:
            self.last_error = 'API returned invalid JSON'
            return None
        self.last_error = None
        return releases if isinstance(releases, list) else None

    def _process_releases(self, releases, owner, repo, include_prereleases, base_url):
        """Process a list of releases and extract the latest one."""
        if not releases:
            return None

        data = None
        for release in releases:
            if release.get('draft'):
                continue
            if include_prereleases or not release.get('prerelease', False):
                data = release
                break
        if not data:
            return None

        tag_name = data.get('tag_name', '')
        return {
            'tag_name': tag_name,
            'html_url': self._build_release_html_url(owner, repo, tag_name, base_url),
            'name': data.get('name'),
            'body': data.get('body') or '',
            'published_at': data.get('created_at') or data.get('published_at'),
            'prerelease': bool(data.get('prerelease', False))
        }

    def get_latest_release(self, owner, repo, include_prereleases=False, platform='gitea', instance_url=None):
        """
        Fetch the latest release for a Gitea-compatible repository.

        Args:
            owner: Repository owner (e.g., 'driftywinds')
            repo: Repository name (e.g., 'hubrise')
            include_prereleases: If True, include pre-releases
            platform: One of 'codeberg', 'gitea', 'forgejo'
            instance_url: For self-hosted instances (e.g., 'gitea.example.com')
        """
        base_url = self._build_base_url(platform, instance_url)
        quoted_owner = urllib.parse.quote(owner, safe='')
        quoted_repo = urllib.parse.quote(repo, safe='')
        self.last_error = None
        url = f"{base_url}/api/v1/repos/{quoted_owner}/{quoted_repo}/releases?limit=100"

        releases = []
        token = self.get_token(platform, instance_url)
        for page in range(1, 6):
            page_url = f"{url}&page={page}"
            page_releases = self._fetch_releases(
                page_url, {'Authorization': f'token {token}'} if token else {}
            )
            if page_releases is None and token:
                token = None
                page_releases = self._fetch_releases(page_url, {})
            if page_releases is None:
                break
            releases.extend(page_releases)
            if len(page_releases) < 100:
                break

        if not releases:
            if self.last_error:
                print(f"Error fetching release for {owner}/{repo} on {platform}: {self.last_error}")
            return None

        return self._process_releases(releases, owner, repo, include_prereleases, base_url)

    def test_token(self, token, platform='gitea', instance_url=None):
        """Test if a token is valid by making a simple API call."""
        base_url = self._build_base_url(platform, instance_url)
        url = f"{base_url}/api/v1/user"
        headers = {'Authorization': f'token {token}'}
        try:
            resp = requests.get(url, headers=headers, timeout=10, allow_redirects=False)
            return resp.status_code == 200
        except requests.exceptions.RequestException:
            return False


gitea_api = GiteaCompatibleAPI()


def get_api_handler(platform):
    """Return the appropriate API handler for the given platform."""
    if platform == 'github':
        return github_api
    elif platform == 'gitlab':
        return gitlab_api
    elif platform in GITEA_COMPATIBLE_PLATFORMS:
        return gitea_api
    else:
        raise ValueError(f"Unsupported platform: {platform}")


# Monitoring Thread
def _endpoints_for_repository(repo):
    """Resolve the user's endpoints that should receive this repository's releases."""
    if repo.notify_mode == 'none':
        return []
    endpoints = AppriseEndpoint.query.filter_by(user_id=repo.user_id).all()
    if repo.notify_mode == 'selected':
        selected = {endpoint.id for endpoint in repo.endpoints}
        return [endpoint for endpoint in endpoints if endpoint.id in selected]
    return endpoints


class MonitoringService:
    def __init__(self):
        self.running = False
        self.thread = None
        self._lock = threading.Lock()
        self._trigger_lock = threading.Lock()
        self._manual_thread = None

    def start(self):
        with self._trigger_lock:
            if self.running and self.thread and self.thread.is_alive():
                return
            self.running = True
            self.thread = threading.Thread(target=self._monitor_loop, daemon=True, name='hubrise-monitor')
            self.thread.start()

    def stop(self):
        self.running = False
        if self.thread and self.thread is not threading.current_thread():
            self.thread.join(timeout=5)

    def run_once(self, force=False):
        """Run one poll. Returns stats, or None when another poll is already running."""
        if not self._lock.acquire(blocking=False):
            return None
        run = None
        try:
            with app.app_context():
                run = PollRun(started_at=_utcnow_naive(), status='running')
                db.session.add(run)
                db.session.commit()
                try:
                    stats = self._check_repositories(force=force)
                    run = db.session.get(PollRun, run.id)
                    run.status = 'success'
                    run.repos_checked = stats['checked']
                    run.releases_found = stats['releases']
                    run.notifications_queued = stats['queued']
                    run.finished_at = _utcnow_naive()
                    db.session.commit()
                    PollRun.query.filter(PollRun.started_at < _utcnow_naive() - timedelta(days=30)).delete(synchronize_session=False)
                    db.session.commit()
                    return stats
                except Exception as exc:
                    db.session.rollback()
                    run = db.session.get(PollRun, run.id)
                    if run:
                        run.status = 'failed'
                        run.error = str(exc)[:2000]
                        run.finished_at = _utcnow_naive()
                        db.session.commit()
                    raise
        finally:
            self._lock.release()

    def trigger_poll(self):
        """Start a forced poll in the background without blocking the HTTP request."""
        with self._trigger_lock:
            if self._lock.locked() or (self._manual_thread and self._manual_thread.is_alive()):
                return False
            self._manual_thread = threading.Thread(target=self._run_once_safely, daemon=True)
            self._manual_thread.start()
            return True

    def _run_once_safely(self):
        try:
            self.run_once(force=True)
        except Exception as e:
            print(f"Manual poll error: {e}")

    def _monitor_loop(self):
        while self.running:
            try:
                if self._has_due_repositories():
                    self.run_once()
            except Exception as e:
                print(f"Monitor error: {e}")
            # Check every 30s so newly-added or backed-off repositories become due promptly.
            time.sleep(30)

    def _has_due_repositories(self):
        with app.app_context():
            now = _utcnow_naive()
            return any(
                not repo.next_check_at or _as_naive_utc(repo.next_check_at) <= now
                for repo in Repository.query.all()
            )

    def _poll_interval_minutes(self):
        config = Config.query.filter_by(key='polling_interval').first()
        try:
            return max(1, int(config.value)) if config else 60
        except (TypeError, ValueError):
            return 60

    def _repo_interval(self, repo, default_minutes):
        try:
            return max(1, int(repo.check_interval_minutes or default_minutes))
        except (TypeError, ValueError):
            return default_minutes

    def _failure_delay_minutes(self, failures, base_minutes):
        return min(360, max(base_minutes, base_minutes * (2 ** min(max(failures, 1), 5))))

    def _fetch_latest(self, repo, include_prereleases):
        if repo.instance_url:
            host = urllib.parse.urlparse(f'//{repo.instance_url}').hostname
            if not host or not _host_is_safe(host):
                raise ValueError('The repository instance now resolves to a blocked address')
        api_handler = get_api_handler(repo.platform)
        if repo.platform == 'github':
            latest = api_handler.get_latest_release(
                repo.repo_owner, repo.repo_name,
                include_prereleases=include_prereleases
            )
        elif repo.platform == 'gitlab':
            latest = api_handler.get_latest_release(
                repo.repo_owner,
                include_prereleases=include_prereleases,
                instance_url=repo.instance_url
            )
        elif repo.platform in GITEA_COMPATIBLE_PLATFORMS:
            latest = api_handler.get_latest_release(
                repo.repo_owner, repo.repo_name,
                include_prereleases=include_prereleases,
                platform=repo.platform,
                instance_url=repo.instance_url
            )
        else:
            raise ValueError(f"Unknown platform '{repo.platform}'")
        return latest, getattr(api_handler, 'last_error', None)

    def _mark_check_failure(self, repo, error, default_interval):
        now = _utcnow_naive()
        repo.last_checked = now
        repo.last_check_ok = False
        repo.last_error = (error or 'unknown error')[:1000]
        repo.last_error_at = now
        repo.consecutive_failures = (repo.consecutive_failures or 0) + 1
        repo.next_check_at = now + timedelta(
            minutes=self._failure_delay_minutes(repo.consecutive_failures, default_interval)
        )

    def _apply_release(self, repo, latest, default_interval, stats):
        now = _utcnow_naive()
        was_initialized = bool(repo.initialized)
        tag_changed = latest['tag_name'] != repo.latest_release
        queued = 0
        if tag_changed:
            fetched_at = _parse_release_time(latest.get('published_at'))
            previous_at = _as_naive_utc(repo.latest_release_published_at)
            is_older = bool(fetched_at and previous_at and fetched_at < previous_at)
            repo.latest_release = latest['tag_name']
            repo.latest_release_url = latest.get('html_url')
            repo.latest_release_body = latest.get('body', '')
            if fetched_at:
                repo.latest_release_published_at = fetched_at
            repo.initialized = True
            if was_initialized and not is_older:
                queued = self._queue_notifications(repo, latest)
                stats['releases'] += 1
        else:
            # Same tag: refresh body/URL, but never emit another notification.
            latest_body = latest.get('body', '')
            latest_url = latest.get('html_url')
            fetched_at = _parse_release_time(latest.get('published_at'))
            if latest_body and latest_body != repo.latest_release_body:
                repo.latest_release_body = latest_body
            if latest_url and latest_url != repo.latest_release_url:
                repo.latest_release_url = latest_url
            if fetched_at and (
                not repo.latest_release_published_at
                or fetched_at > _as_naive_utc(repo.latest_release_published_at)
            ):
                repo.latest_release_published_at = fetched_at
            repo.initialized = True
        repo.last_checked = now
        repo.last_check_ok = True
        repo.last_error = None
        repo.last_error_at = None
        repo.consecutive_failures = 0
        repo.next_check_at = now + timedelta(minutes=self._repo_interval(repo, default_interval))
        stats['queued'] += queued

    def _check_repositories(self, force=False):
        """Fetch each logical repository once, then fan the result out to every tracker."""
        default_interval = self._poll_interval_minutes()
        now = _utcnow_naive()
        repos = Repository.query.all()
        if not force:
            repos = [
                repo for repo in repos
                if not repo.next_check_at or _as_naive_utc(repo.next_check_at) <= now
            ]

        groups = {}
        for repo in repos:
            key = (
                repo.platform,
                (repo.instance_url or '').lower(),
                (repo.repo_owner or '').lower(),
                (repo.repo_name or '').lower(),
                bool(repo.notify_pre_releases),
            )
            groups.setdefault(key, []).append(repo)

        stats = {'checked': 0, 'releases': 0, 'queued': 0, 'failed': 0}
        for (_, _, owner, name, include_pre), group in groups.items():
            platform = group[0].platform
            display = owner if platform == 'gitlab' else f'{owner}/{name}'
            try:
                latest, error = self._fetch_latest(group[0], include_pre)
            except Exception as exc:
                latest, error = None, str(exc)
            for repo in group:
                stats['checked'] += 1
                try:
                    if latest:
                        self._apply_release(repo, latest, default_interval, stats)
                    elif error:
                        self._mark_check_failure(repo, error, default_interval)
                        stats['failed'] += 1
                    else:
                        # A clean 404/empty release list is a successful check.
                        repo.last_checked = _utcnow_naive()
                        repo.last_check_ok = True
                        repo.last_error = None
                        repo.last_error_at = None
                        repo.consecutive_failures = 0
                        repo.next_check_at = _utcnow_naive() + timedelta(
                            minutes=self._repo_interval(repo, default_interval)
                        )
                    db.session.commit()
                    if latest and repo.initialized:
                        delivery_worker.wake()
                except Exception as exc:
                    db.session.rollback()
                    repo = db.session.get(Repository, repo.id)
                    if repo:
                        self._mark_check_failure(repo, f'check update failed: {exc}', default_interval)
                        db.session.commit()
                    stats['failed'] += 1
                    print(f"Error updating {display}: {exc}")
        return stats

    
    def _resolve_endpoint(self, endpoint_str):
        """
        Decrypt and resolve internal protocol schemas to actual Apprise URLs.
        Handles 'telegram-shared://chat_id' -> 'tgram://token/chat_id'
        """
        try:
            endpoint_str = secret_store.decrypt(endpoint_str)
        except SecretStoreError as exc:
            print(f"Cannot resolve notification endpoint: {exc}")
            return None
        if not endpoint_str:
            return None
        if endpoint_str.startswith('telegram-shared://'):
            chat_id = endpoint_str.split('telegram-shared://')[1]
            token = app.config.get('TELEGRAM_BOT_TOKEN')
            if token:
                # Construct the real Telegram URL
                # tgram://{bot_token}/{chat_id}
                return f"tgram://{token}/{chat_id}"
            else:
                print(f"Error: Shared Telegram Bot Token not configured in environment.")
                return None
        return endpoint_str

    def _display_name(self, repo):
        return repo.repo_owner if repo.platform == 'gitlab' else f"{repo.repo_owner}/{repo.repo_name}"

    def _clean_release_body(self, value):
        body = (value or '').strip()
        # Telegram/Discord/text all dislike control characters other than whitespace.
        return ''.join(char for char in body if ord(char) >= 32 or char in '\n\r\t')

    def _format_delivery(self, repo, release_info, endpoint):
        """Build (title, body, body_format) once; the outbox retries this payload."""
        real_url = self._resolve_endpoint(endpoint.endpoint)
        if not real_url:
            return None
        if not _web_url_is_safe(real_url):
            return None
        release_body = self._clean_release_body(release_info.get('body'))
        title = f"New Release: {self._display_name(repo)}"
        if real_url.startswith('tgram://'):
            return title, self._build_telegram_body(repo, release_info, release_body), 'html'
        if 'discord' in real_url.lower():
            clipped = release_body[:1800] + ('…' if len(release_body) > 1800 else '')
            return title, self._build_discord_body(repo, release_info, clipped), 'markdown'
        return title, self._build_text_body(repo, release_info, release_body[:3500]), 'text'

    def _queue_notifications(self, repo, release_info):
        """Create idempotent outbox rows for every endpoint routed to this repo."""
        queued = 0
        tag_hash = hashlib.sha256(str(release_info.get('tag_name') or '').encode('utf-8')).hexdigest()[:32]
        for endpoint in _endpoints_for_repository(repo):
            dedupe_key = f'{repo.id}:{endpoint.id}:{tag_hash}'
            if NotificationDelivery.query.filter_by(dedupe_key=dedupe_key).first():
                continue
            formatted = self._format_delivery(repo, release_info, endpoint)
            if formatted is None:
                print(f"Skipping notification to {endpoint.name}: endpoint could not be resolved or is blocked")
                continue
            title, body, body_format = formatted
            db.session.add(NotificationDelivery(
                user_id=repo.user_id,
                repo_id=repo.id,
                endpoint_id=endpoint.id,
                dedupe_key=dedupe_key,
                repo_name=self._display_name(repo),
                endpoint_name=endpoint.name,
                release_tag=release_info.get('tag_name'),
                release_url=release_info.get('html_url') or repo.latest_release_url,
                title=title,
                body=body,
                body_format=body_format,
                status='pending',
                attempts=0,
                next_attempt_at=_utcnow_naive(),
            ))
            queued += 1
        return queued


    def _build_telegram_body(self, repo, release_info, release_body):
        """Build a Telegram HTML body with the notes in a `<pre>` code block.

        Telegram's message limit is 4096 characters, and Apprise adds the title to
        the body, so the code block is trimmed to fit instead of being cut into
        unbalanced tags by Apprise's splitter.
        """
        head = f"Version {_telegram_escape(release_info.get('tag_name') or '')} has been released!"
        name = release_info.get('name')
        if name:
            head += f"\nRelease Name: {_telegram_escape(name)}"
        tail = f"\nView Release: {_telegram_escape(release_info.get('html_url') or '')}"

        if not release_body:
            return f"{head}{tail}"

        escaped = _telegram_escape(release_body)
        marker = '\n… (truncated)'
        reserve = _TELEGRAM_TITLE_RESERVE + len(head) + len(tail) + len('\n\nRelease Notes:\n<pre></pre>')
        budget = _TELEGRAM_BODY_LIMIT - reserve - len(marker)
        if budget <= 0:
            escaped = '…'
        elif len(escaped) > budget:
            cut = escaped[:budget].rstrip()
            # Never leave a half-written entity such as "&am" at the cut point.
            cut = re.sub(r'&[a-zA-Z#0-9]*$', '', cut).rstrip()
            escaped = cut + marker
        return f"{head}\n\nRelease Notes:\n<pre>{escaped}</pre>{tail}"

    def _build_discord_body(self, repo, release_info, release_body):
        """Build notification body with Discord markdown formatting"""
        body_parts = [f"Version {release_info['tag_name']} has been released!"]
    
        if release_info.get('name'):
            body_parts.append(f"Release Name: {release_info['name']}")
    
        if release_body:
            # Escape backticks to prevent code block injection
            # Replace ` with ′ (prime symbol)
            safe_body = release_body.replace('`', '′')
        
            body_parts.append("\nRelease Notes:")
            body_parts.append(f"```\n{safe_body}\n```")
    
        body_parts.append(f"\nView Release: {release_info['html_url']}")
    
        return '\n'.join(body_parts)

    def _build_text_body(self, repo, release_info, release_body):
        """Build notification body for text-based services"""
        body_parts = [f"Version {release_info['tag_name']} has been released!"]
    
        if release_info.get('name'):
            body_parts.append(f"Release Name: {release_info['name']}")
    
        if release_body:
            body_parts.append("\nRelease Notes:")
            body_parts.append("---")
            body_parts.append(release_body)
            body_parts.append("---")
    
        body_parts.append(f"\nView Release: {release_info['html_url']}")
    
        return '\n'.join(body_parts)

    def _send_apprise_notification(self, endpoint, title, body, body_format='text'):
        """Send one notification. Returns (ok, error) so callers can record the truth."""
        try:
            import apprise
            apobj = apprise.Apprise()
            if not apobj.add(endpoint):
                return False, 'Apprise rejected the endpoint URL'
            if body_format == 'html':
                sent = apobj.notify(title=title, body=body, body_format=apprise.NotifyFormat.HTML)
            elif body_format == 'markdown':
                sent = apobj.notify(title=title, body=body, body_format=apprise.NotifyFormat.MARKDOWN)
            else:
                sent = apobj.notify(title=title, body=body, body_format=apprise.NotifyFormat.TEXT)
            return (True, None) if sent else (False, 'Apprise reported a delivery failure')
        except ImportError:
            return False, 'Apprise library is not installed on the server'
        except Exception as exc:
            return False, str(exc)

monitor_service = MonitoringService()


class DeliveryWorker:
    """Durable notification outbox. At-least-once delivery with backoff."""

    MAX_ATTEMPTS = 8
    BACKOFF_SECONDS = (60, 300, 900, 3600, 21600, 86400)

    def __init__(self):
        self._wake = threading.Event()
        self._started = False
        self._thread = None
        self._lock = threading.Lock()
        self._last_cleanup = 0

    def start(self):
        with self._lock:
            if self._started:
                return
            self._started = True
            self._thread = threading.Thread(target=self._loop, daemon=True, name='hubrise-outbox')
            self._thread.start()

    def stop(self):
        with self._lock:
            self._started = False
            self._wake.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(timeout=5)

    def wake(self):
        self._wake.set()

    def _loop(self):
        while self._started:
            try:
                self.process_once()
            except Exception as exc:
                print(f"Delivery worker error: {exc}")
            self._wake.wait(timeout=5)
            self._wake.clear()

    def _next_attempt(self, attempts):
        delay = self.BACKOFF_SECONDS[min(max(attempts - 1, 0), len(self.BACKOFF_SECONDS) - 1)]
        return _utcnow_naive() + timedelta(seconds=delay)

    def _safe_error(self, message, real_url):
        text = (message or 'delivery failed')[:500]
        if real_url:
            text = text.replace(real_url, mask_endpoint(real_url))
        return text

    def process_once(self, limit=20):
        sent = failed = retried = 0
        with app.app_context():
            now = _utcnow_naive()
            if time.time() - self._last_cleanup > 3600:
                self._last_cleanup = time.time()
                cutoff = now - timedelta(days=30)
                NotificationDelivery.query.filter(
                    NotificationDelivery.created_at < cutoff,
                    NotificationDelivery.status.in_(('sent', 'failed')),
                ).delete(synchronize_session=False)
                db.session.commit()
            rows = NotificationDelivery.query.filter(
                NotificationDelivery.status == 'pending',
                NotificationDelivery.next_attempt_at <= now,
            ).order_by(NotificationDelivery.next_attempt_at).limit(limit).all()

            for delivery in rows:
                real_url = None
                endpoint = db.session.get(AppriseEndpoint, delivery.endpoint_id) if delivery.endpoint_id else None
                if not endpoint:
                    delivery.status = 'failed'
                    delivery.last_error = 'The notification endpoint was deleted.'
                    delivery.next_attempt_at = None
                    failed += 1
                    db.session.commit()
                    continue

                try:
                    real_url = monitor_service._resolve_endpoint(endpoint.endpoint)
                    if not real_url:
                        raise ValueError('The endpoint could not be resolved or decrypted.')
                    if not _web_url_is_safe(real_url):
                        raise ValueError('The endpoint host is blocked by the SSRF policy.')
                    ok, error = monitor_service._send_apprise_notification(
                        real_url, delivery.title, delivery.body, delivery.body_format or 'text'
                    )
                    delivery.attempts = (delivery.attempts or 0) + 1
                    if ok:
                        delivery.status = 'sent'
                        delivery.sent_at = _utcnow_naive()
                        delivery.next_attempt_at = None
                        delivery.last_error = None
                        sent += 1
                    else:
                        delivery.last_error = self._safe_error(error, real_url)
                        if delivery.attempts >= self.MAX_ATTEMPTS:
                            delivery.status = 'failed'
                            delivery.next_attempt_at = None
                            failed += 1
                        else:
                            delivery.next_attempt_at = self._next_attempt(delivery.attempts)
                            retried += 1
                    db.session.commit()
                except Exception as exc:
                    db.session.rollback()
                    delivery = db.session.get(NotificationDelivery, delivery.id)
                    if delivery:
                        delivery.attempts = (delivery.attempts or 0) + 1
                        delivery.last_error = self._safe_error(str(exc), real_url)
                        if delivery.attempts >= self.MAX_ATTEMPTS:
                            delivery.status = 'failed'
                            delivery.next_attempt_at = None
                            failed += 1
                        else:
                            delivery.next_attempt_at = self._next_attempt(delivery.attempts)
                            retried += 1
                        db.session.commit()
        return {'sent': sent, 'failed': failed, 'retried': retried}


delivery_worker = DeliveryWorker()

# Authentication helpers
_LOGIN_WINDOW_SECONDS = 15 * 60
_LOGIN_MAX_ATTEMPTS = 10
_login_failures = {}
_login_lock = threading.Lock()
_registration_lock = threading.Lock()


def _login_key():
    return request.remote_addr or 'unknown'


def _login_is_blocked(key):
    now = time.monotonic()
    with _login_lock:
        entry = _login_failures.get(key)
        if not entry:
            return False
        count, first = entry
        if now - first > _LOGIN_WINDOW_SECONDS:
            _login_failures.pop(key, None)
            return False
        return count >= _LOGIN_MAX_ATTEMPTS


def _record_login_failure(key):
    now = time.monotonic()
    with _login_lock:
        count, first = _login_failures.get(key, (0, now))
        if now - first > _LOGIN_WINDOW_SECONDS:
            count, first = 0, now
        _login_failures[key] = (count + 1, first)
        if len(_login_failures) > 1000:
            cutoff = now - _LOGIN_WINDOW_SECONDS
            _login_failures.update({k: v for k, v in _login_failures.items() if v[1] >= cutoff})


def _clear_login_failures(key):
    with _login_lock:
        _login_failures.pop(key, None)


def _current_user():
    user_id = session.get('user_id')
    if not user_id:
        return None
    user = db.session.get(User, user_id)
    if not user:
        session.clear()
        return None
    if session.get('sv') != (user.session_version or 0):
        session.clear()
        return None
    return user


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = _current_user()
        if not user:
            return jsonify({'error': 'Authentication required'}), 401
        g.user = user
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = _current_user()
        if not user:
            return jsonify({'error': 'Authentication required'}), 401
        if not user.is_admin:
            return jsonify({'error': 'Admin access required'}), 403
        g.user = user
        return f(*args, **kwargs)
    return decorated

# Routes
@app.route('/healthz')
def healthz():
    """Liveness/readiness probe for Docker and reverse proxies."""
    try:
        db.session.execute(db.text('SELECT 1'))
        return jsonify({'status': 'ok', 'version': APP_VERSION})
    except Exception:
        return jsonify({'status': 'unavailable'}), 503


@app.route('/')
def index():
    if UI_DIR:
        return send_from_directory(UI_DIR, 'index.html')
    return (
        '<!doctype html><meta charset="utf-8"><title>Hubrise UI is not built</title>'
        '<style>body{font:16px/1.5 system-ui;max-width:44rem;margin:12vh auto;padding:0 1.5rem;color:#111}'
        'code{background:#f1f1f1;padding:.15em .4em;border-radius:4px}</style>'
        '<h1>Hubrise UI is not built</h1>'
        '<p>The API is running, but the frontend bundle is missing.</p>'
        '<p>Build it with <code>cd frontend &amp;&amp; npm ci &amp;&amp; npm run build</code>, then restart Hubrise. '
        'The Docker image already includes a built UI.</p>',
        503,
        {'Content-Type': 'text/html; charset=utf-8'},
    )

@app.route('/api/register', methods=['POST'])
def register():
    if _rate_limited('register', 5, 3600):
        return jsonify({'error': 'Too many registration attempts. Try again later.'}), 429
    data = _json_dict()
    if data is None:
        return jsonify({'error': 'Invalid JSON body'}), 400
    username = data.get('username')
    password = data.get('password')
    username = username.strip() if isinstance(username, str) else ''
    password = password if isinstance(password, str) else ''

    if not _USERNAME_RE.match(username):
        return jsonify({'error': 'Username must be 3–80 characters using letters, numbers, dot, dash, or underscore'}), 400
    password_error = _password_error(password)
    if password_error:
        return jsonify({'error': password_error}), 400

    reg_config = Config.query.filter_by(key='registrations_enabled').first()
    if reg_config and reg_config.value == 'false':
        return jsonify({'error': 'Registrations are disabled. Contact an administrator.'}), 403

    with _registration_lock:
        if User.query.filter(db.func.lower(User.username) == username.lower()).first():
            return jsonify({'error': 'Username already exists'}), 400
        is_admin = User.query.count() == 0
        user = User(
            username=username,
            password=generate_password_hash(password),
            is_admin=is_admin,
        )
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return jsonify({'error': 'Username already exists'}), 400

    return jsonify({'message': 'User created successfully', 'is_admin': is_admin}), 201


@app.route('/api/login', methods=['POST'])
def login():
    if _rate_limited('login_attempt', 30, 300):
        return jsonify({'error': 'Too many login attempts. Try again in a few minutes.'}), 429
    data = _json_dict()
    if data is None:
        return jsonify({'error': 'Invalid JSON body'}), 400
    username = data.get('username').strip() if isinstance(data.get('username'), str) else ''
    password = data.get('password') if isinstance(data.get('password'), str) else ''
    key = _login_key()

    if _login_is_blocked(key):
        return jsonify({'error': 'Too many login attempts. Try again in a few minutes.'}), 429

    user = User.query.filter_by(username=username).first()
    if not user and username:
        user = User.query.filter(db.func.lower(User.username) == username.lower()).first()

    if user and check_password_hash(user.password, password):
        _clear_login_failures(key)
        _issue_session(user)
        return jsonify({
            'message': 'Login successful',
            'username': user.username,
            'is_admin': user.is_admin,
            'csrf_token': session['csrf_token'],
        })

    _record_login_failure(key)
    return jsonify({'error': 'Invalid credentials'}), 401


@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'message': 'Logged out'})


@app.route('/api/user', methods=['GET'])
@login_required
def get_user():
    user = g.user
    if not session.get('csrf_token'):
        session['csrf_token'] = secrets.token_urlsafe(32)
    return jsonify({
        'username': user.username,
        'is_admin': user.is_admin,
        'telegram_bot_configured': bool(app.config.get('TELEGRAM_BOT_TOKEN')),
        'telegram_bot_username': app.config.get('TELEGRAM_BOT_USERNAME') or 'hubrise_bot',
        'theme': user.theme or 'system',
        'hour24': bool(user.hour24),
        'csrf_token': session['csrf_token'],
    })


@app.route('/api/me/password', methods=['PUT'])
@login_required
def change_own_password():
    if _rate_limited('password_change', 5, 3600, key=str(g.user.id)):
        return jsonify({'error': 'Too many password changes. Try again later.'}), 429
    data = _json_dict()
    if data is None:
        return jsonify({'error': 'Invalid JSON body'}), 400
    current = data.get('current_password') if isinstance(data.get('current_password'), str) else ''
    new = data.get('new_password') if isinstance(data.get('new_password'), str) else ''
    if not check_password_hash(g.user.password, current):
        return jsonify({'error': 'Current password is incorrect'}), 400
    error = _password_error(new)
    if error:
        return jsonify({'error': error}), 400
    g.user.password = generate_password_hash(new)
    g.user.session_version = (g.user.session_version or 0) + 1
    db.session.commit()
    session['sv'] = g.user.session_version
    return jsonify({'message': 'Password changed. Other sessions have been signed out.'})


@app.route('/api/me/preferences', methods=['PUT'])
@login_required
def update_preferences():
    data = _json_dict()
    if data is None:
        return jsonify({'error': 'Invalid JSON body'}), 400
    if 'theme' in data:
        if data['theme'] not in ('light', 'dark', 'system'):
            return jsonify({'error': 'theme must be light, dark, or system'}), 400
        g.user.theme = data['theme']
    if 'hour24' in data:
        if not isinstance(data['hour24'], bool):
            return jsonify({'error': 'hour24 must be true or false'}), 400
        g.user.hour24 = data['hour24']
    db.session.commit()
    return jsonify({'message': 'Preferences updated', 'theme': g.user.theme, 'hour24': bool(g.user.hour24)})


@app.route('/api/repositories', methods=['GET', 'POST'])
@login_required
def repositories():
    if request.method == 'GET':
        query = Repository.query.filter_by(user_id=session['user_id'])
        limit = request.args.get('limit', type=int)
        if limit is not None:
            query = query.offset(max(request.args.get('offset', 0, type=int) or 0, 0)).limit(min(max(limit, 1), 500))
        repos = query.all()
        return jsonify([{
            'id': r.id,
            'repo_url': r.repo_url,
            'repo_owner': r.repo_owner,
            'repo_name': r.repo_name,
            'platform': r.platform,
            'latest_release': r.latest_release,
            'latest_release_url': r.latest_release_url,
            'has_notes': bool(r.latest_release_body),
            'notify_pre_releases': r.notify_pre_releases,
            'notify_mode': r.notify_mode or 'all',
            'routing_count': len(r.endpoints) if (r.notify_mode or 'all') == 'selected' else None,
            'last_checked': r.last_checked.isoformat() if r.last_checked else None,
            'last_check_ok': r.last_check_ok,
            'last_error': r.last_error,
            'last_error_at': r.last_error_at.isoformat() if r.last_error_at else None,
            'next_check_at': r.next_check_at.isoformat() if r.next_check_at else None,
            'check_interval_minutes': r.check_interval_minutes,
            'added_at': r.added_at.isoformat() if r.added_at else None
        } for r in repos])
    
    elif request.method == 'POST':
        if _rate_limited('repo_add', 20, 60, key=str(g.user.id)):
            return jsonify({'error': 'Too many repository additions. Try again shortly.'}), 429
        data = _json_dict()
        if data is None:
            return jsonify({'error': 'Invalid JSON body'}), 400
        repo_url = str(data.get('repo_url', '')).strip()
        if len(repo_url) > 2000:
            return jsonify({'error': 'Repository URL is too long'}), 400
        requested_platform = data.get('platform')
        requested_platform = str(requested_platform).strip().lower() if requested_platform else None

        if requested_platform and requested_platform not in ('github', 'gitlab', 'codeberg', 'gitea', 'forgejo'):
            return jsonify({'error': 'Invalid platform'}), 400

        try:
            repo_host, repo_port, raw_parts = _split_repository_url(repo_url)
        except ValueError as exc:
            return jsonify({'error': str(exc)}), 400
        if not repo_url or not repo_host:
            return jsonify({'error': 'Invalid repository URL'}), 400

        # Pick a platform from the explicit selection, otherwise detect the public hosts.
        platform = requested_platform
        if platform is None:
            if repo_host in GITHUB_HOSTS:
                platform = 'github'
            elif repo_host in GITLAB_HOSTS or 'gitlab' in repo_host:
                platform = 'gitlab'
            elif repo_host in CODEBERG_HOSTS:
                platform = 'codeberg'
            else:
                return jsonify({'error': 'Unsupported repository URL. GitHub, GitLab and Codeberg are detected automatically; choose Gitea or Forgejo for your own instance.'}), 400

        if platform == 'github':
            if repo_host not in GITHUB_HOSTS:
                return jsonify({'error': 'GitHub repositories must be hosted on github.com'}), 400
            cleaned = _clean_repo_path(raw_parts[:2])
            if not cleaned or len(cleaned) < 2:
                return jsonify({'error': 'Invalid GitHub URL: expected github.com/owner/repo'}), 400
            owner, name = cleaned
        elif platform == 'gitlab':
            if repo_host in GITHUB_HOSTS:
                return jsonify({'error': 'That is a GitHub URL. Use the GitHub platform or Auto-detect.'}), 400
            cleaned = _clean_repo_path(raw_parts, stop_at_dash=True)
            if not cleaned or len(cleaned) < 2:
                return jsonify({'error': 'Invalid GitLab URL: expected a group/project path'}), 400
            owner, name = '/'.join(cleaned), cleaned[-1]
        else:  # codeberg, gitea, forgejo
            if repo_host in GITHUB_HOSTS or repo_host in GITLAB_HOSTS:
                return jsonify({'error': f'That is not a {platform.title()} URL'}), 400
            cleaned = _clean_repo_path(raw_parts[:2])
            if not cleaned or len(cleaned) < 2:
                return jsonify({'error': f'Invalid {platform.title()} URL: expected owner/repo'}), 400
            owner, name = cleaned

        instance_url = _instance_for(platform, repo_host, repo_port)
        if instance_url and not _host_is_safe(repo_host):
            return jsonify({'error': 'That instance address is not allowed. Resolve it to a public host or enable ALLOW_PRIVATE_ENDPOINTS.'}), 400

        # Check by logical identity so trailing slashes, case, or .git suffixes cannot add duplicates.
        existing = next((
            row for row in Repository.query.filter_by(user_id=session['user_id']).all()
            if row.platform == platform
            and (row.repo_owner or '').lower() == owner.lower()
            and (row.repo_name or '').lower() == name.lower()
            and (row.instance_url or '').lower() == (instance_url or '').lower()
        ), None)

        if existing:
            return jsonify({'error': 'Repository already added'}), 400

        # Fetch initial release info
        latest = None
        initial_error = None
        try:
            api_handler = get_api_handler(platform)
            if platform == 'github':
                latest = api_handler.get_latest_release(owner, name)
            elif platform == 'gitlab':
                latest = api_handler.get_latest_release(owner, instance_url=instance_url)
            elif platform in GITEA_COMPATIBLE_PLATFORMS:
                latest = api_handler.get_latest_release(
                    owner, name, platform=platform, instance_url=instance_url
                )
            initial_error = getattr(api_handler, 'last_error', None) if latest is None else None
        except ValueError as e:
            return jsonify({'error': str(e)}), 400

        repo = Repository(
            user_id=session['user_id'],
            repo_url=repo_url,
            repo_owner=owner,
            repo_name=name,
            platform=platform,
            instance_url=instance_url,
            latest_release=latest['tag_name'] if latest else None,
            latest_release_url=latest['html_url'] if latest else None,
            latest_release_published_at=_parse_release_time(latest.get('published_at')) if latest else None,
            latest_release_body=latest.get('body', '') if latest else None,
            initialized=True,
            last_checked=_utcnow_naive(),
            last_check_ok=not bool(initial_error),
            last_error=initial_error,
            last_error_at=_utcnow_naive() if initial_error else None,
            next_check_at=_utcnow_naive() + timedelta(minutes=60),
            notify_mode='all',
        )
        db.session.add(repo)
        db.session.commit()

        return jsonify({'message': 'Repository added', 'id': repo.id}), 201

@app.route('/api/repositories/<int:repo_id>/pre-releases', methods=['PUT'])
@login_required
def toggle_pre_releases(repo_id):
    repo = Repository.query.filter_by(id=repo_id, user_id=session['user_id']).first()
    if not repo:
        return jsonify({'error': 'Repository not found'}), 404
    
    data = _json_dict()
    if data is None:
        return jsonify({'error': 'Invalid JSON body'}), 400
    if not isinstance(data.get('enabled'), bool):
        return jsonify({'error': 'enabled must be true or false'}), 400
    repo.notify_pre_releases = data['enabled']
    db.session.commit()
    
    return jsonify({'message': 'Pre-release setting updated', 'notify_pre_releases': repo.notify_pre_releases})

@app.route('/api/repositories/<int:repo_id>', methods=['GET', 'DELETE'])
@login_required
def repository_detail(repo_id):
    repo = Repository.query.filter_by(id=repo_id, user_id=session['user_id']).first()
    if not repo:
        return jsonify({'error': 'Repository not found'}), 404

    if request.method == 'GET':
        return jsonify({
            'id': repo.id,
            'latest_release': repo.latest_release,
            'latest_release_url': repo.latest_release_url,
            'latest_release_body': repo.latest_release_body,
        })

    db.session.delete(repo)
    db.session.commit()
    return jsonify({'message': 'Repository deleted'})


@app.route('/api/repositories/<int:repo_id>/routing', methods=['GET', 'PUT'])
@login_required
def repository_routing(repo_id):
    repo = Repository.query.filter_by(id=repo_id, user_id=session['user_id']).first()
    if not repo:
        return jsonify({'error': 'Repository not found'}), 404

    if request.method == 'GET':
        available = AppriseEndpoint.query.filter_by(user_id=session['user_id']).order_by(AppriseEndpoint.id).all()
        return jsonify({
            'mode': repo.notify_mode or 'all',
            'endpoint_ids': [endpoint.id for endpoint in repo.endpoints],
            'check_interval_minutes': repo.check_interval_minutes,
            'available_endpoints': [{
                'id': endpoint.id,
                'name': endpoint.name,
                'endpoint_masked': _safe_mask_endpoint(endpoint.endpoint),
            } for endpoint in available],
        })

    data = _json_dict()
    if data is None:
        return jsonify({'error': 'Invalid JSON body'}), 400
    mode = data.get('mode')
    if mode not in ('all', 'selected', 'none'):
        return jsonify({'error': "mode must be 'all', 'selected', or 'none'"}), 400
    interval = data.get('check_interval_minutes')
    if interval is not None:
        if not isinstance(interval, int) or isinstance(interval, bool) or interval < 1 or interval > 10080:
            return jsonify({'error': 'check_interval_minutes must be null or 1–10080'}), 400
    endpoint_ids = data.get('endpoint_ids', [])
    if not isinstance(endpoint_ids, list) or any(not isinstance(value, int) for value in endpoint_ids):
        return jsonify({'error': 'endpoint_ids must be a list of integers'}), 400
    if endpoint_ids and any(isinstance(value, bool) for value in endpoint_ids):
        return jsonify({'error': 'endpoint_ids must be a list of integers'}), 400
    endpoint_ids = list(dict.fromkeys(endpoint_ids))
    if len(endpoint_ids) > 100:
        return jsonify({'error': 'Too many endpoints selected'}), 400

    owned = AppriseEndpoint.query.filter_by(user_id=session['user_id']).filter(
        AppriseEndpoint.id.in_(endpoint_ids) if endpoint_ids else False
    ).all()
    if len(owned) != len(endpoint_ids):
        return jsonify({'error': 'One or more endpoints do not belong to you'}), 400
    repo.notify_mode = mode
    repo.endpoints = owned
    repo.check_interval_minutes = interval
    db.session.commit()
    return jsonify({'message': 'Routing updated', 'mode': mode, 'endpoint_ids': endpoint_ids})

@app.route('/api/notifications/deliveries', methods=['GET'])
@login_required
def notification_deliveries():
    try:
        limit = min(max(int(request.args.get('limit', 50)), 1), 100)
        offset = max(int(request.args.get('offset', 0)), 0)
    except (TypeError, ValueError):
        return jsonify({'error': 'limit and offset must be integers'}), 400
    query = NotificationDelivery.query.filter_by(user_id=session['user_id'])
    total = query.count()
    rows = query.order_by(NotificationDelivery.created_at.desc()).offset(offset).limit(limit).all()
    counts = dict(db.session.query(NotificationDelivery.status, db.func.count()).filter_by(
        user_id=session['user_id']
    ).group_by(NotificationDelivery.status).all())
    return jsonify({
        'total': total,
        'counts': counts,
        'deliveries': [{
            'id': d.id,
            'repo_name': d.repo_name,
            'endpoint_name': d.endpoint_name,
            'release_tag': d.release_tag,
            'release_url': d.release_url,
            'status': d.status,
            'attempts': d.attempts,
            'last_error': d.last_error,
            'created_at': d.created_at.isoformat() if d.created_at else None,
            'sent_at': d.sent_at.isoformat() if d.sent_at else None,
        } for d in rows],
    })


@app.route('/api/notifications/deliveries/<int:delivery_id>/retry', methods=['POST'])
@login_required
def retry_notification_delivery(delivery_id):
    delivery = NotificationDelivery.query.filter_by(id=delivery_id, user_id=session['user_id']).first()
    if not delivery:
        return jsonify({'error': 'Delivery not found'}), 404
    if delivery.status != 'failed':
        return jsonify({'error': 'Only failed deliveries can be retried'}), 400
    delivery.status = 'pending'
    delivery.attempts = 0
    delivery.last_error = None
    delivery.next_attempt_at = _utcnow_naive()
    db.session.commit()
    delivery_worker.wake()
    return jsonify({'message': 'Delivery queued for retry'})


@app.route('/api/apprise-endpoints', methods=['GET', 'POST'])
@login_required
def apprise_endpoints():
    if request.method == 'GET':
        query = AppriseEndpoint.query.filter_by(user_id=session['user_id'])
        limit = request.args.get('limit', type=int)
        if limit is not None:
            query = query.offset(max(request.args.get('offset', 0, type=int) or 0, 0)).limit(min(max(limit, 1), 500))
        endpoints = query.all()
        return jsonify([{
            'id': e.id,
            'endpoint': _safe_mask_endpoint(e.endpoint),
            'endpoint_masked': _safe_mask_endpoint(e.endpoint),
            'name': e.name,
            'added_at': e.added_at.isoformat() if e.added_at else None
        } for e in endpoints])
    
    elif request.method == 'POST':
        data = _json_dict()
        if data is None:
            return jsonify({'error': 'Invalid JSON body'}), 400
        endpoint = data.get('endpoint', '')
        name = data.get('name', '')
        endpoint = endpoint.strip() if isinstance(endpoint, str) else ''
        name = name.strip() if isinstance(name, str) else ''
        
        if not endpoint:
            return jsonify({'error': 'Endpoint required'}), 400
        if len(endpoint) > 2000:
            return jsonify({'error': 'Endpoint is too long'}), 400
        if len(name) > 100:
            return jsonify({'error': 'Name must be 100 characters or fewer'}), 400
        if not _web_url_is_safe(endpoint):
            return jsonify({'error': 'That endpoint is not allowed. Resolve it to a public host or enable ALLOW_PRIVATE_ENDPOINTS.'}), 400
        
        apprise_ep = AppriseEndpoint(
            user_id=session['user_id'],
            endpoint=secret_store.encrypt(endpoint),
            name=name or f'{urllib.parse.urlparse(endpoint).scheme or "apprise"} endpoint'
        )
        db.session.add(apprise_ep)
        db.session.commit()
        
        return jsonify({'message': 'Endpoint added', 'id': apprise_ep.id}), 201

@app.route('/api/apprise-endpoints/<int:endpoint_id>', methods=['DELETE'])
@login_required
def delete_apprise_endpoint(endpoint_id):
    endpoint = AppriseEndpoint.query.filter_by(id=endpoint_id, user_id=session['user_id']).first()
    if not endpoint:
        return jsonify({'error': 'Endpoint not found'}), 404
    
    db.session.delete(endpoint)
    db.session.commit()
    return jsonify({'message': 'Endpoint deleted'})

@app.route('/api/apprise-endpoints/<int:endpoint_id>/test', methods=['POST'])
@login_required
def test_apprise_endpoint(endpoint_id):
    if _rate_limited('endpoint_test', 10, 60, key=str(g.user.id)):
        return jsonify({'error': 'Too many test notifications. Try again in a minute.'}), 429
    endpoint = AppriseEndpoint.query.filter_by(id=endpoint_id, user_id=session['user_id']).first()
    if not endpoint:
        return jsonify({'error': 'Endpoint not found'}), 404
    
    try:
        # Resolve shared bot URL if needed
        real_url = monitor_service._resolve_endpoint(endpoint.endpoint)
        if not real_url:
            return jsonify({'error': 'Failed to resolve endpoint. If this is a shared Telegram bot, contact admin.'}), 400
        if not _web_url_is_safe(real_url):
            return jsonify({'error': 'That endpoint is not allowed. Resolve it to a public host or enable ALLOW_PRIVATE_ENDPOINTS.'}), 400

        ok, error = monitor_service._send_apprise_notification(
            real_url,
            "Test Notification - Hubrise",
            "This is a test notification. If you received this, your Apprise endpoint is configured correctly!",
            body_format='text',
        )
        if ok:
            return jsonify({'message': 'Test notification sent successfully!'})
        safe_error = (error or 'delivery failed').replace(real_url, mask_endpoint(real_url))[:500]
        return jsonify({'error': f'Failed to send test notification: {safe_error}'}), 400
    except Exception as e:
        return jsonify({'error': f'Error sending notification: {str(e)[:500]}'}), 400

@app.route('/api/admin/config', methods=['GET', 'POST'])
@admin_required
def admin_config():
    if request.method == 'GET':
        interval = Config.query.filter_by(key='polling_interval').first()
        reg_enabled = Config.query.filter_by(key='registrations_enabled').first()
        tokens = PlatformToken.query.all()

        return jsonify({
            'polling_interval': int(interval.value) if interval and str(interval.value).isdigit() else 60,
            'registrations_enabled': reg_enabled.value == 'true' if reg_enabled else True,
            'tokens': [{
                'id': t.id,
                'token': mask_token(_decrypt_token_record(t)),
                'platform': t.platform,
                'label': t.label,
                'instance_url': t.instance_url,
                'rate_limit_remaining': t.rate_limit_remaining,
                'rate_limit_reset': t.rate_limit_reset.isoformat() if t.rate_limit_reset else None
            } for t in tokens]
        })
    
    elif request.method == 'POST':
        data = _json_dict()
        if data is None:
            return jsonify({'error': 'Invalid JSON body'}), 400

        updates = {}
        if 'polling_interval' in data:
            try:
                interval = int(data['polling_interval'])
            except (TypeError, ValueError):
                return jsonify({'error': 'Polling interval must be a whole number of minutes'}), 400
            if interval < 1 or interval > 10080:
                return jsonify({'error': 'Interval must be between 1 and 10080 minutes'}), 400
            updates['polling_interval'] = str(interval)

        if 'registrations_enabled' in data:
            if not isinstance(data['registrations_enabled'], bool):
                return jsonify({'error': 'registrations_enabled must be true or false'}), 400
            updates['registrations_enabled'] = 'true' if data['registrations_enabled'] else 'false'

        for key, value in updates.items():
            config = Config.query.filter_by(key=key).first()
            if config:
                config.value = value
            else:
                db.session.add(Config(key=key, value=value))
        db.session.commit()
        return jsonify({'message': 'Config updated'})

@app.route('/api/admin/tokens', methods=['POST', 'DELETE'])
@admin_required
def admin_tokens():
    if request.method == 'POST':
        if _rate_limited('admin_token_add', 20, 3600, key=str(g.user.id)):
            return jsonify({'error': 'Too many token additions. Try again later.'}), 429
        data = _json_dict()
        if data is None:
            return jsonify({'error': 'Invalid JSON body'}), 400
        token = data.get('token', '')
        platform = data.get('platform', 'github')
        label = data.get('label', '')
        token = token.strip() if isinstance(token, str) else ''
        label = label.strip() if isinstance(label, str) else ''
        platform = platform.strip().lower() if isinstance(platform, str) else 'github'

        if not token:
            return jsonify({'error': 'Token required'}), 400
        if len(token) > 500:
            return jsonify({'error': 'Token is too long'}), 400
        if len(label) > 100:
            return jsonify({'error': 'Label must be 100 characters or fewer'}), 400

        if platform not in ('github', 'gitlab') + GITEA_COMPATIBLE_PLATFORMS:
            return jsonify({'error': 'Invalid platform. Supported: github, gitlab, codeberg, gitea, forgejo'}), 400

        # Normalise and validate the instance so a token is only ever attached to the
        # host the administrator explicitly chose.
        raw_instance = data.get('instance_url', '')
        instance_text = raw_instance.strip() if isinstance(raw_instance, str) else ''
        instance_url_val = None
        if instance_text:
            parsed_instance = urllib.parse.urlparse(
                instance_text if '//' in instance_text else f'https://{instance_text}'
            )
            instance_host = (parsed_instance.hostname or '').lower()
            try:
                instance_port = parsed_instance.port
            except ValueError:
                return jsonify({'error': 'Invalid instance URL'}), 400
            if not instance_host:
                return jsonify({'error': 'Invalid instance URL'}), 400
            if not _host_is_safe(instance_host):
                return jsonify({'error': 'That instance address is not allowed. Resolve it to a public host or enable ALLOW_PRIVATE_ENDPOINTS.'}), 400
            instance_url_val = _instance_for(platform, instance_host, instance_port)

        if platform == 'github' and instance_text:
            return jsonify({'error': 'GitHub tokens do not take an instance URL'}), 400
        if platform in ('gitea', 'forgejo') and not instance_url_val:
            return jsonify({'error': f'{platform.title()} tokens require an instance URL'}), 400

        # Validate the token by making a test call
        try:
            api_handler = get_api_handler(platform)
            if platform == 'github':
                is_valid = api_handler.test_token(token)
            elif platform == 'gitlab':
                is_valid = api_handler.test_token(token, instance_url=instance_url_val)
            else:
                is_valid = api_handler.test_token(token, platform=platform, instance_url=instance_url_val)

            if not is_valid:
                return jsonify({'error': f'Token validation failed for {platform}. Check the token is correct and has the right permissions.'}), 400
        except Exception as e:
            print(f"Token validation error: {e}")
            # Allow adding even if validation fails (network issue)

        platform_token = PlatformToken(
            token=secret_store.encrypt(token),
            platform=platform,
            label=label or f"{platform.title()} Token",
            instance_url=instance_url_val
        )
        db.session.add(platform_token)
        db.session.commit()

        return jsonify({'message': f'{platform.title()} token added', 'id': platform_token.id}), 201

    elif request.method == 'DELETE':
        data = _json_dict()
        if data is None:
            return jsonify({'error': 'Invalid JSON body'}), 400
        token_id = data.get('id')
        token = db.session.get(PlatformToken, token_id) if isinstance(token_id, int) and not isinstance(token_id, bool) else None
        if token:
            db.session.delete(token)
            db.session.commit()
        return jsonify({'message': 'Token deleted'})

@app.route('/api/admin/metrics', methods=['GET'])
@admin_required
def admin_metrics():
    return jsonify({
        'version': APP_VERSION,
        'scheduler_running': bool(monitor_service.running),
        'users': User.query.count(),
        'repositories': Repository.query.count(),
        'endpoints': AppriseEndpoint.query.count(),
        'deliveries': dict(db.session.query(NotificationDelivery.status, db.func.count()).group_by(NotificationDelivery.status).all()),
        'last_poll': (PollRun.query.order_by(PollRun.started_at.desc()).first().status
                      if PollRun.query.first() else None),
    })


@app.route('/api/admin/poll-status', methods=['GET'])
@admin_required
def poll_status():
    runs = PollRun.query.order_by(PollRun.started_at.desc()).limit(20).all()
    current = PollRun.query.filter_by(status='running').order_by(PollRun.started_at.desc()).first()
    return jsonify({
        'running': bool(current),
        'current': {
            'id': current.id,
            'started_at': current.started_at.isoformat() if current.started_at else None,
        } if current else None,
        'runs': [{
            'id': run.id,
            'started_at': run.started_at.isoformat() if run.started_at else None,
            'finished_at': run.finished_at.isoformat() if run.finished_at else None,
            'status': run.status,
            'repos_checked': run.repos_checked,
            'releases_found': run.releases_found,
            'notifications_queued': run.notifications_queued,
            'error': run.error,
        } for run in runs],
    })


@app.route('/api/admin/poll-now', methods=['POST'])
@admin_required
def poll_now():
    """Trigger an immediate background poll of all repositories."""
    if _rate_limited('poll_now', 6, 60, key=str(g.user.id)):
        return jsonify({'error': 'Too many manual polls. Try again in a minute.'}), 429
    started = monitor_service.trigger_poll()
    if started:
        return jsonify({'message': 'Poll started in the background'}), 202
    return jsonify({'message': 'A poll is already running'}), 409


@app.route('/api/admin/debug-repo/<int:repo_id>', methods=['GET'])
@admin_required
def debug_repo(repo_id):
    """Debug endpoint: Test fetching the latest release for a specific repo via RAW API call.
    Bypasses the try/except in get_latest_release to show the actual error."""
    repo = db.session.get(Repository, repo_id)
    if not repo:
        return jsonify({'error': 'Repository not found'}), 404

    result = {
        'repo_id': repo.id,
        'repo_url': repo.repo_url,
        'repo_owner': repo.repo_owner,
        'repo_name': repo.repo_name,
        'platform': repo.platform,
        'instance_url': repo.instance_url,
        'notify_pre_releases': repo.notify_pre_releases,
        'current_stored': {
            'latest_release': repo.latest_release,
            'has_body': bool(repo.latest_release_body),
            'body_length': len(repo.latest_release_body or ''),
            'has_url': bool(repo.latest_release_url),
        },
        'api_test': None,
    }

    try:
        if repo.platform == 'gitlab':
            # Make the RAW API call to see the ACTUAL error
            import urllib.parse

            base_url = 'https://gitlab.com' if not repo.instance_url else f'https://{repo.instance_url}'
            encoded_path = urllib.parse.quote(repo.repo_owner, safe='')
            api_url = f'{base_url}/api/v4/projects/{encoded_path}/releases?per_page=20'

            token = gitlab_api.get_token(repo.instance_url)
            result['api_test'] = {
                'request_url': api_url,
                'has_token': bool(token),
            }

            try:
                resp = requests.get(
                    api_url,
                    headers={'PRIVATE-TOKEN': token} if token else {},
                    timeout=30,
                    allow_redirects=False,
                )
                result['api_test']['http_status'] = resp.status_code
                result['api_test']['headers_received'] = dict(resp.headers)

                if resp.status_code == 200:
                    releases = resp.json()
                    result['api_test']['release_count'] = len(releases)
                    if releases:
                        r = releases[0]
                        result['api_test']['success'] = True
                        result['api_test']['tag_name'] = r.get('tag_name')
                        result['api_test']['name'] = r.get('name')
                        body = (r.get('description') or '')[:2000]
                        result['api_test']['has_body'] = bool(body)
                        result['api_test']['body_length'] = len(body)
                        result['api_test']['body_preview'] = body[:200]
                    else:
                        result['api_test']['success'] = False
                        result['api_test']['error'] = 'API returned empty releases array'
                else:
                    result['api_test']['success'] = False
                    result['api_test']['error'] = f'HTTP {resp.status_code}'
                    result['api_test']['response_body'] = resp.text[:2000]
            except requests.exceptions.SSLError as e:
                result['api_test']['success'] = False
                result['api_test']['error'] = f'SSL Error: {str(e)}'
            except requests.exceptions.ConnectionError as e:
                result['api_test']['success'] = False
                result['api_test']['error'] = f'Connection Error: {str(e)}'
            except requests.exceptions.Timeout as e:
                result['api_test']['success'] = False
                result['api_test']['error'] = f'Timeout: {str(e)}'
            except requests.exceptions.RequestException as e:
                result['api_test']['success'] = False
                result['api_test']['error'] = f'Request Error: {type(e).__name__}: {str(e)}'
        elif repo.platform == 'github':
            # For GitHub, go through the normal handler (it already has good error logging)
            api_handler = get_api_handler(repo.platform)
            latest = api_handler.get_latest_release(
                repo.repo_owner, repo.repo_name,
                include_prereleases=repo.notify_pre_releases
            )
            if latest:
                result['api_test'] = {
                    'success': True,
                    'tag_name': latest['tag_name'],
                    'name': latest['name'],
                    'has_body': bool(latest.get('body', '')),
                    'body_length': len(latest.get('body', '')),
                    'body_preview': (latest.get('body', '') or '')[:200],
                    'html_url': latest['html_url'],
                    'prerelease': latest['prerelease'],
                    'published_at': latest.get('published_at'),
                }
            else:
                result['api_test'] = {
                    'success': False,
                    'error': 'No release data returned',
                }
        elif repo.platform in GITEA_COMPATIBLE_PLATFORMS:
            # Gitea-compatible platforms (Codeberg, Gitea, Forgejo)
            base_url = gitea_api._build_base_url(repo.platform, repo.instance_url)
            api_url = f'{base_url}/api/v1/repos/{repo.repo_owner}/{repo.repo_name}/releases?limit=20'

            result['api_test'] = {
                'request_url': api_url,
                'has_token': bool(gitea_api.get_token(repo.platform, repo.instance_url)),
                'platform': repo.platform,
            }

            try:
                headers = {}
                token = gitea_api.get_token(repo.platform, repo.instance_url)
                if token:
                    headers['Authorization'] = f'token {token}'

                resp = requests.get(api_url, headers=headers, timeout=30, allow_redirects=False)
                result['api_test']['http_status'] = resp.status_code
                result['api_test']['headers_received'] = dict(resp.headers)

                if resp.status_code == 200:
                    releases = resp.json()
                    result['api_test']['release_count'] = len(releases)
                    if releases:
                        r = releases[0]
                        result['api_test']['success'] = True
                        result['api_test']['tag_name'] = r.get('tag_name')
                        result['api_test']['name'] = r.get('name')
                        body = (r.get('body') or '')[:2000]
                        result['api_test']['has_body'] = bool(body)
                        result['api_test']['body_length'] = len(body)
                        result['api_test']['body_preview'] = body[:200]
                    else:
                        result['api_test']['success'] = False
                        result['api_test']['error'] = 'API returned empty releases array'
                else:
                    result['api_test']['success'] = False
                    result['api_test']['error'] = f'HTTP {resp.status_code}'
                    result['api_test']['response_body'] = resp.text[:2000]
            except requests.exceptions.SSLError as e:
                result['api_test']['success'] = False
                result['api_test']['error'] = f'SSL Error: {str(e)}'
            except requests.exceptions.ConnectionError as e:
                result['api_test']['success'] = False
                result['api_test']['error'] = f'Connection Error: {str(e)}'
            except requests.exceptions.Timeout as e:
                result['api_test']['success'] = False
                result['api_test']['error'] = f'Timeout: {str(e)}'
            except requests.exceptions.RequestException as e:
                result['api_test']['success'] = False
                result['api_test']['error'] = f'Request Error: {type(e).__name__}: {str(e)}'
        else:
            result['api_test'] = {'error': f'Unknown platform: {repo.platform}'}
    except Exception as e:
        result['api_test'] = {'success': False, 'error': f'{type(e).__name__}: {str(e)}'}

    return jsonify(result)

@app.route('/api/admin/users', methods=['GET', 'POST'])
@admin_required
def admin_users():
    if request.method == 'GET':
        users = User.query.order_by(User.id).all()
        repo_counts = dict(db.session.query(Repository.user_id, db.func.count()).group_by(Repository.user_id).all())
        endpoint_counts = dict(db.session.query(AppriseEndpoint.user_id, db.func.count()).group_by(AppriseEndpoint.user_id).all())
        return jsonify([{
            'id': u.id,
            'username': u.username,
            'is_admin': u.is_admin,
            'created_at': u.created_at.isoformat() if u.created_at else None,
            'repo_count': repo_counts.get(u.id, 0),
            'endpoint_count': endpoint_counts.get(u.id, 0)
        } for u in users])
    
    elif request.method == 'POST':
        if _rate_limited('admin_user_create', 20, 3600, key=str(g.user.id)):
            return jsonify({'error': 'Too many user creations. Try again later.'}), 429
        data = _json_dict()
        if data is None:
            return jsonify({'error': 'Invalid JSON body'}), 400
        username = data.get('username', '')
        password = data.get('password', '')
        is_admin = data.get('is_admin', False)
        username = username.strip() if isinstance(username, str) else ''
        password = password if isinstance(password, str) else ''

        if not _USERNAME_RE.match(username):
            return jsonify({'error': 'Username must be 3–80 characters using letters, numbers, dot, dash, or underscore'}), 400
        password_error = _password_error(password)
        if password_error:
            return jsonify({'error': password_error}), 400
        if not isinstance(is_admin, bool):
            return jsonify({'error': 'is_admin must be true or false'}), 400

        if User.query.filter(db.func.lower(User.username) == username.lower()).first():
            return jsonify({'error': 'Username already exists'}), 400

        user = User(
            username=username,
            password=generate_password_hash(password),
            is_admin=is_admin
        )
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return jsonify({'error': 'Username already exists'}), 400

        return jsonify({'message': 'User created', 'id': user.id}), 201

@app.route('/api/admin/users/<int:user_id>', methods=['PUT', 'DELETE'])
@admin_required
def admin_user_manage(user_id):
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if request.method == 'PUT':
        data = _json_dict()
        if data is None:
            return jsonify({'error': 'Invalid JSON body'}), 400
        if 'is_admin' in data and not isinstance(data['is_admin'], bool):
            return jsonify({'error': 'is_admin must be true or false'}), 400
        if 'password' in data and data['password'] is not None and not isinstance(data['password'], str):
            return jsonify({'error': 'Password must be a string'}), 400
        if 'password' in data and data['password']:
            password_error = _password_error(data['password'])
            if password_error:
                return jsonify({'error': password_error}), 400
        if 'password' in data and not data['password']:
            return jsonify({'error': 'Password cannot be empty'}), 400

        with _registration_lock:
            # Prevent removing the last admin.
            if 'is_admin' in data and not data['is_admin']:
                admin_count = User.query.filter_by(is_admin=True).count()
                if admin_count == 1 and user.is_admin:
                    return jsonify({'error': 'Cannot remove the last admin'}), 400

            if 'is_admin' in data:
                user.is_admin = data['is_admin']
                if not data['is_admin']:
                    user.session_version = (user.session_version or 0) + 1

            if 'password' in data:
                user.password = generate_password_hash(data['password'])
                user.session_version = (user.session_version or 0) + 1

            db.session.commit()

        if user.id == session.get('user_id'):
            session['sv'] = user.session_version
        return jsonify({'message': 'User updated'})
    
    elif request.method == 'DELETE':
        with _registration_lock:
            # Prevent deleting yourself.
            if user.id == session['user_id']:
                return jsonify({'error': 'Cannot delete your own account'}), 400

            # Prevent deleting the last admin.
            if user.is_admin:
                admin_count = User.query.filter_by(is_admin=True).count()
                if admin_count == 1:
                    return jsonify({'error': 'Cannot delete the last admin'}), 400

            db.session.delete(user)
            db.session.commit()
        return jsonify({'message': 'User deleted'})

@app.route('/api/version')
def version():
    return jsonify({'version': APP_VERSION})


@app.route('/api/config/registrations-enabled', methods=['GET'])
def get_registrations_enabled():
    """Public endpoint to check whether account creation is available."""
    config = Config.query.filter_by(key='registrations_enabled').first()
    enabled = config.value == 'true' if config else True
    return jsonify({'enabled': enabled, 'setup_required': User.query.count() == 0})

def _table_columns(conn, table):
    return {row[1] for row in conn.execute(text(f'PRAGMA table_info({table})')).fetchall()}


def _add_column(conn, table, column, ddl):
    if column not in _table_columns(conn, table):
        conn.execute(text(f'ALTER TABLE {table} ADD COLUMN {ddl}'))


def _dedupe_repositories(conn):
    """Collapse legacy logical duplicates before adding the unique expression index."""
    rows = conn.execute(text(
        'SELECT id, user_id, platform, repo_owner, repo_name, COALESCE(instance_url, \'\'), '
        'latest_release, latest_release_url, latest_release_body, latest_release_published_at, '
        'notify_pre_releases, last_checked FROM repository ORDER BY id'
    )).fetchall()
    keep = {}
    for row in rows:
        key = (row[1], row[2], (row[3] or '').lower(), (row[4] or '').lower(), (row[5] or '').lower())
        current = keep.get(key)
        if current is None:
            keep[key] = list(row)
            continue
        # Preserve the newest/richest release metadata and the most permissive flag.
        if row[11] and (not current[11] or row[11] > current[11]):
            current[6:10] = row[6:10]
            conn.execute(text(
                'UPDATE repository SET latest_release = :release, latest_release_url = :url, '
                'latest_release_body = :body, latest_release_published_at = :published WHERE id = :id'
            ), {
                'release': current[6], 'url': current[7], 'body': current[8],
                'published': current[9], 'id': current[0],
            })
        current[10] = int(bool(current[10]) or bool(row[10]))
        conn.execute(text('UPDATE repository SET notify_pre_releases = :flag WHERE id = :id'),
                     {'flag': current[10], 'id': current[0]})
        conn.execute(text('DELETE FROM repository WHERE id = :id'), {'id': row[0]})
    conn.commit()


def init_database():
    """Create the schema, run idempotent migrations, and seed default settings."""
    with app.app_context():
        db.create_all()

        with db.engine.connect() as conn:
            # User/session preferences and revocation.
            _add_column(conn, 'user', 'session_version', 'session_version INTEGER DEFAULT 0')
            _add_column(conn, 'user', 'theme', "theme VARCHAR(12) DEFAULT 'system'")
            _add_column(conn, 'user', 'hour24', 'hour24 BOOLEAN DEFAULT 0')

            # Repository health, scheduling, and routing.
            _add_column(conn, 'repository', 'latest_release_body', 'latest_release_body TEXT')
            _add_column(conn, 'repository', 'notify_pre_releases', 'notify_pre_releases BOOLEAN DEFAULT 0')
            _add_column(conn, 'repository', 'initialized', 'initialized BOOLEAN DEFAULT 0')
            _add_column(conn, 'repository', 'latest_release_published_at', 'latest_release_published_at DATETIME')
            _add_column(conn, 'repository', 'platform', "platform VARCHAR(20) DEFAULT 'github'")
            _add_column(conn, 'repository', 'instance_url', 'instance_url VARCHAR(500)')
            _add_column(conn, 'repository', 'notify_mode', "notify_mode VARCHAR(10) DEFAULT 'all'")
            _add_column(conn, 'repository', 'last_check_ok', 'last_check_ok BOOLEAN')
            _add_column(conn, 'repository', 'last_error', 'last_error TEXT')
            _add_column(conn, 'repository', 'last_error_at', 'last_error_at DATETIME')
            _add_column(conn, 'repository', 'consecutive_failures', 'consecutive_failures INTEGER DEFAULT 0')
            _add_column(conn, 'repository', 'next_check_at', 'next_check_at DATETIME')
            _add_column(conn, 'repository', 'check_interval_minutes', 'check_interval_minutes INTEGER')

            # Token metadata from older releases.
            _add_column(conn, 'github_token', 'platform', "platform VARCHAR(20) DEFAULT 'github'")
            _add_column(conn, 'github_token', 'label', 'label VARCHAR(100)')
            _add_column(conn, 'github_token', 'instance_url', 'instance_url VARCHAR(500)')

            conn.execute(text("UPDATE user SET session_version = 0 WHERE session_version IS NULL"))
            conn.execute(text("UPDATE user SET theme = 'system' WHERE theme IS NULL"))
            conn.execute(text("UPDATE user SET hour24 = 0 WHERE hour24 IS NULL"))
            conn.execute(text("UPDATE repository SET notify_mode = 'all' WHERE notify_mode IS NULL"))
            conn.execute(text("UPDATE repository SET consecutive_failures = 0 WHERE consecutive_failures IS NULL"))
            conn.execute(text("UPDATE repository SET initialized = 1 WHERE initialized IS NULL"))
            conn.execute(text("UPDATE repository SET platform = 'github' WHERE platform IS NULL"))
            conn.execute(text("UPDATE github_token SET platform = 'github' WHERE platform IS NULL"))
            conn.execute(text("UPDATE github_token SET label = 'GitHub Token' WHERE label IS NULL"))
            conn.execute(text("UPDATE repository SET instance_url = 'demo.gitea.com' WHERE platform = 'gitea' AND instance_url IS NULL"))
            conn.commit()

            _dedupe_repositories(conn)

            # SQLite treats NULLs as distinct in UNIQUE constraints, so use an expression index.
            conn.execute(text(
                'CREATE UNIQUE INDEX IF NOT EXISTS ux_repository_identity ON repository '
                '(user_id, platform, lower(repo_owner), lower(repo_name), COALESCE(lower(instance_url), \'\'))'
            ))
            conn.execute(text('CREATE INDEX IF NOT EXISTS ix_repository_user ON repository (user_id)'))
            conn.execute(text('CREATE INDEX IF NOT EXISTS ix_repository_due ON repository (next_check_at)'))
            conn.execute(text('CREATE INDEX IF NOT EXISTS ix_endpoint_user ON apprise_endpoint (user_id)'))
            conn.execute(text('CREATE INDEX IF NOT EXISTS ix_token_platform_instance ON github_token (platform, instance_url)'))
            conn.execute(text('CREATE INDEX IF NOT EXISTS ix_delivery_user_created ON notification_delivery (user_id, created_at)'))
            conn.execute(text('CREATE INDEX IF NOT EXISTS ix_delivery_due ON notification_delivery (status, next_attempt_at)'))
            conn.execute(text('PRAGMA user_version = 3'))
            conn.execute(text("UPDATE poll_run SET status = 'failed', finished_at = CURRENT_TIMESTAMP, error = 'Interrupted by restart' WHERE status = 'running'"))
            conn.commit()

        if not Config.query.filter_by(key='polling_interval').first():
            db.session.add(Config(key='polling_interval', value='60'))
        if not Config.query.filter_by(key='registrations_enabled').first():
            db.session.add(Config(key='registrations_enabled', value='true'))

        # Encrypt any secrets left by older versions. Encryption is idempotent.
        encrypted = False
        for endpoint in AppriseEndpoint.query.all():
            if endpoint.endpoint and not secret_store.is_encrypted(endpoint.endpoint):
                endpoint.endpoint = secret_store.encrypt(endpoint.endpoint)
                encrypted = True
        for token in PlatformToken.query.all():
            if token.token and not secret_store.is_encrypted(token.token):
                token.token = secret_store.encrypt(token.token)
                encrypted = True
        if encrypted:
            print('Migrated stored notification endpoints and platform tokens to encrypted storage.')
        db.session.commit()


def bootstrap():
    """Initialise the database and start the background monitor exactly once."""
    if getattr(app, '_hubrise_bootstrapped', False):
        return
    init_database()
    if _acquire_scheduler_lock():
        monitor_service.start()
        delivery_worker.start()
    else:
        print('Scheduler is already running in another process; this worker will serve requests only.')
    app._hubrise_bootstrapped = True
    print("Starting Hubrise Release Monitor...")


if __name__ == '__main__':
    bootstrap()
    debug = os.getenv('FLASK_DEBUG', '').lower() in ('1', 'true', 'yes', 'on')
    port = int(os.getenv('PORT', '5000'))
    print(f"Access the web interface at: http://0.0.0.0:{port}")
    app.run(debug=debug, host='0.0.0.0', port=port, use_reloader=False)
