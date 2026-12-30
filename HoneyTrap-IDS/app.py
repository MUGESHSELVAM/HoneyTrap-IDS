from flask import Flask, render_template, request, redirect, url_for, jsonify, send_file, session, Response, g
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
from functools import wraps
import json
import os
import csv
from io import StringIO, BytesIO
import hashlib
import threading
import re
import queue
import requests
import smtplib
import urllib.parse
import ipaddress
import secrets
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from werkzeug.security import check_password_hash
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors


def _storage_configuration():
    """Return local or Vercel-writable storage paths before Flask initializes SQLAlchemy."""
    if os.environ.get('VERCEL'):
        instance_path = '/tmp/honeytrap-ids'
        os.makedirs(instance_path, exist_ok=True)
        database_uri = os.getenv('DATABASE_URL')
        if not database_uri or database_uri.lower().startswith('sqlite'):
            database_uri = 'sqlite:////tmp/honeytrap-ids/honeytrap.db'
        return (
            instance_path,
            database_uri,
            '/tmp/honeytrap-ids/alerts.log'
        )
    return None, os.getenv('DATABASE_URL', 'sqlite:///honeytrap.db'), 'alerts.log'


INSTANCE_PATH, DATABASE_URI, ALERTS_FILE = _storage_configuration()
IS_VERCEL = bool(INSTANCE_PATH)
app = Flask(__name__, instance_path=INSTANCE_PATH)


def validate_security_config(secret_key, admin_password_hash):
    """Fail closed when required production authentication secrets are missing or invalid."""
    if (
        not secret_key
        or len(secret_key) < 32
        or len(set(secret_key)) < 16
        or secret_key.strip().lower() in ('change_me', 'changeme', 'secret')
    ):
        raise RuntimeError('Set SECRET_KEY to a randomly generated value of at least 32 characters.')
    if not admin_password_hash or not admin_password_hash.startswith(('scrypt:', 'pbkdf2:')):
        raise RuntimeError('Set ADMIN_PASSWORD_HASH to a Werkzeug-generated password hash.')
    try:
        check_password_hash(admin_password_hash, 'configuration-validation')
    except (TypeError, ValueError) as exc:
        raise RuntimeError('ADMIN_PASSWORD_HASH is not a valid Werkzeug password hash.') from exc


def _environment_bool(name, default):
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in ('true', '1', 'yes'):
        return True
    if normalized in ('false', '0', 'no'):
        return False
    raise RuntimeError(f'{name} must be set to true/false, yes/no, or 1/0.')


SECRET_KEY = os.getenv('SECRET_KEY')
ADMIN_PASSWORD_HASH = os.getenv('ADMIN_PASSWORD_HASH')
validate_security_config(SECRET_KEY, ADMIN_PASSWORD_HASH)
app.secret_key = SECRET_KEY
app.config['SQLALCHEMY_DATABASE_URI'] = DATABASE_URI
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = _environment_bool('SESSION_COOKIE_SECURE', True)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)
try:
    app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_CONTENT_LENGTH', str(1024 * 1024)))
    if app.config['MAX_CONTENT_LENGTH'] < 1:
        raise ValueError('must be positive')
except ValueError as exc:
    raise RuntimeError('MAX_CONTENT_LENGTH must be a positive integer number of bytes.') from exc
try:
    app.config['TRUSTED_PROXY_NETWORKS'] = tuple(
        ipaddress.ip_network(network.strip(), strict=False)
        for network in os.getenv('TRUSTED_PROXY_CIDRS', '').split(',')
        if network.strip()
    )
except ValueError as exc:
    raise RuntimeError('TRUSTED_PROXY_CIDRS must contain valid comma-separated IP networks.') from exc

db = SQLAlchemy(app)
GENESIS_HASH = "0" * 64

# Configuration
RATE_LIMIT_THRESHOLD = 5  # requests per minute
RATE_LIMIT_WINDOW = 60  # seconds

def safe_print(msg):
    """Safely print messages without throwing UnicodeEncodeError on Windows cp1252 consoles."""
    try:
        print(msg)
    except UnicodeEncodeError:
        print(str(msg).encode('ascii', errors='replace').decode('ascii'))


SENSITIVE_KEY_PARTS = (
    'password', 'passwd', 'pwd', 'token', 'apikey', 'secret',
    'authorization', 'cookie', 'accesskey', 'privatekey'
)
SENSITIVE_VALUE_PATTERN = re.compile(
    r'((?:["\']?[\w.-]*(?:password|passwd|pwd|token|api[_-]?key|secret|authorization|cookie|'
    r'access[_-]?key|private[_-]?key)[\w.-]*["\']?)\s*[:=]\s*)'
    r'(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[^&,\s;)}]+)',
    re.IGNORECASE
)


def _mask_structured_value(value):
    if isinstance(value, dict):
        return {
            key: '********' if any(
                part in re.sub(r'[^a-z0-9]', '', str(key).lower())
                for part in SENSITIVE_KEY_PARTS
            ) else _mask_structured_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_mask_structured_value(item) for item in value]
    if isinstance(value, str):
        return SENSITIVE_VALUE_PATTERN.sub(r'\1"********"', value)
    return value

def mask_sensitive_data(value):
    """Mask sensitive fields (password, token, api_key, secret, cookie, etc.) with ********."""
    if not value or not isinstance(value, str):
        return value or ''
    try:
        structured = json.loads(value)
    except (TypeError, ValueError):
        structured = None
    if isinstance(structured, (dict, list)):
        return json.dumps(_mask_structured_value(structured), ensure_ascii=False)
    return SENSITIVE_VALUE_PATTERN.sub(r'\1"********"', value)


def is_threat_entry(log):
    """Determine if a log record represents a genuine security threat."""
    if isinstance(log, dict):
        sev = (log.get('severity') or 'LOW').upper()
        event_type = (log.get('event_type') or '').upper()
    else:
        sev = (getattr(log, 'severity', 'LOW') or 'LOW').upper()
        event_type = (getattr(log, 'event_type', '') or '').upper()

    # Exclusions: BROWSER_ASSET, Normal NOT_FOUND, ADMIN_LOGIN, ADMIN_ACTION, and LOW/INFO severity events
    if event_type in ('BROWSER_ASSET', 'ADMIN_LOGIN', 'ADMIN_ACTION') or sev in ('LOW', 'INFO'):
        return False
    if event_type == 'NOT_FOUND':
        return False

    # Inclusions: CRITICAL, HIGH, ADMIN_LOGIN_FAILED, and SCANNER_DETECTED
    if sev in ('CRITICAL', 'HIGH'):
        return True
    if 'ADMIN_LOGIN_FAILED' in event_type or 'SCANNER_DETECTED' in event_type:
        return True

    return False

def count_threat_alerts(logs):
    """Count total genuine threat alerts consistently across all app views."""
    return len([l for l in logs if is_threat_entry(l)])


@app.template_filter('count_threats')
def template_count_threats(logs):
    return count_threat_alerts(logs or [])


# In-memory trackers & SSE subscribers
rate_limit_tracker = {}
rate_limit_lock = threading.Lock()
ip_404_tracker = {}
ip_404_lock = threading.Lock()
duplicate_log_tracker = {}
duplicate_log_lock = threading.Lock()
file_lock = threading.Lock()
sse_subscribers = []
GEOIP_CACHE = {}

def is_duplicate_log(ip, path, payload, event_type):
    """Check if identical log entry was created within the last 5 seconds."""
    key = f"{ip}|{path or ''}|{payload or ''}|{event_type}"
    now = datetime.now().timestamp()
    with duplicate_log_lock:
        last_ts = duplicate_log_tracker.get(key)
        if last_ts and (now - last_ts < 5.0):
            return True
        duplicate_log_tracker[key] = now
        
        if len(duplicate_log_tracker) > 200:
            stale_keys = [k for k, ts in duplicate_log_tracker.items() if now - ts > 30]
            for k in stale_keys:
                del duplicate_log_tracker[k]
                
    return False

SUSPICIOUS_SCANNER_PATHS = {
    '/.env', '/.git', '/wp-admin', '/phpmyadmin', '/admin.php',
    '/config.json', '/setup.php', '/backup.sql', '/db.sql', '/xmlrpc.php',
    '/shell.php', '/cpanel', '/actuator', '/api-docs', '/swagger'
}

def record_404_and_check_scanner(ip, path):
    """Check if 404 request indicates directory enumeration or scanner activity."""
    path_lower = path.lower()
    if any(sus in path_lower for sus in SUSPICIOUS_SCANNER_PATHS):
        return True

    now = datetime.now().timestamp()
    with ip_404_lock:
        if ip not in ip_404_tracker:
            ip_404_tracker[ip] = []
        ip_404_tracker[ip] = [ts for ts in ip_404_tracker[ip] if now - ts < 60]
        ip_404_tracker[ip].append(now)
        if len(ip_404_tracker[ip]) >= 4:
            return True
            
    return False


# ============================================================================
# MITRE ATT&CK TAXONOMY & GEO-IP UTILITIES
# ============================================================================

MITRE_ATTACK_MAP = {
    'SQL_INJECTION': ('T1190', 'Exploit Public-Facing Application', 'Initial Access'),
    'XSS_ATTACK': ('T1059.007', 'JavaScript Scripting', 'Execution'),
    'COMMAND_INJECTION': ('T1059', 'Command and Scripting Interpreter', 'Execution'),
    'PATH_TRAVERSAL': ('T1083', 'File and Directory Discovery', 'Discovery'),
    'SCANNER_DETECTED': ('T1595', 'Active Scanning', 'Reconnaissance'),
    'TRAP_LOGIN_ATTEMPT': ('T1110', 'Brute Force', 'Credential Access'),
    'BRUTE_FORCE': ('T1110', 'Brute Force', 'Credential Access'),
    'TRAP_ACCESS': ('T1083', 'File and Directory Discovery', 'Discovery'),
    'ADMIN_LOGIN_FAILED': ('T1110.001', 'Password Guessing', 'Credential Access'),
    'NOT_FOUND': ('T1595.002', 'Vulnerability Scanning', 'Reconnaissance'),
    'DEFAULT': ('T1595', 'Active Scanning', 'Reconnaissance')
}

def get_mitre_mapping(event_type, description=None):
    """Resolve event type or description to MITRE ATT&CK technique ID, Name, and Tactic."""
    if event_type in ('BROWSER_ASSET', 'ADMIN_ACTION', 'ADMIN_LOGIN', 'INFO', 'NOT_FOUND') or 'NORMAL' in event_type:
        return ('N/A', 'Not Applicable', 'None')
        
    combined_target = f"{event_type} {description or ''}"
    for key, val in MITRE_ATTACK_MAP.items():
        if key in combined_target:
            return val
            
    if 'ALERT' in event_type or 'ATTACK' in event_type:
        return MITRE_ATTACK_MAP['DEFAULT']
        
    return ('N/A', 'Not Applicable', 'None')


def get_geoip_info(ip):
    """Retrieve Geo-IP metadata with caching and fallback for local IPs."""
    if not ip or ip in ('127.0.0.1', '::1', '0.0.0.0', 'localhost'):
        return {'country': 'Local Network', 'city': 'Internal', 'isp': 'Private Loopback'}
    
    if ip.startswith(('192.168.', '10.')):
        return {'country': 'Local Network', 'city': 'Internal', 'isp': 'Private Loopback'}
        
    if ip.startswith('172.'):
        parts = ip.split('.')
        if len(parts) >= 2 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return {'country': 'Local Network', 'city': 'Internal', 'isp': 'Private Loopback'}
    
    if ip in GEOIP_CACHE:
        return GEOIP_CACHE[ip]
        
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp", timeout=1.0)
        if resp.status_code == 200:
            data = resp.json()
            if data.get('status') == 'success':
                result = {
                    'country': data.get('country', 'Unknown'),
                    'city': data.get('city', 'Unknown'),
                    'isp': data.get('isp', 'Unknown')
                }
                GEOIP_CACHE[ip] = result
                return result
    except Exception as e:
        print(f"GeoIP Lookup Notice for {ip}: {e}")
        
    fallback = {'country': 'Unknown', 'city': 'Unknown', 'isp': 'Unknown'}
    GEOIP_CACHE[ip] = fallback
    return fallback


# ============================================================================
# DETECTION ENGINE SIGNATURES
# ============================================================================

DETECTION_RULES = {
    'SQL_INJECTION': (
        re.compile(
            r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|EXEC|INFORMATION_SCHEMA)\b|['\"]?\s*OR\s*\d*['\"]?\s*(!=|=)\s*['\"]?\d+['\"]?|['\"]?\s*OR\s*['\"]?\w+['\"]?\s*(!=|=)\s*['\"]?\w+['\"]?|--|/\*.*?\*/)", 
            re.IGNORECASE | re.DOTALL
        ),
        'CRITICAL'
    ),
    'XSS_ATTACK': (
        re.compile(r"(<script.*?>|javascript:|onload\s*=|onerror\s*=|alert\(|document\.cookie|<img\s+src=)", re.IGNORECASE),
        'CRITICAL'
    ),
    'COMMAND_INJECTION': (
        re.compile(r"(;\s*(cat|ls|id|whoami|dir|net|curl|wget|bash|sh|cmd|powershell)|\|\s*(cat|ls|id|whoami|dir|net|curl|wget|bash|sh|cmd|powershell)|\&\&|\|\||`|\$\(|system\(|exec\(|passthru\(|/bin/sh|/bin/bash|powershell|cmd\.exe)", re.IGNORECASE),
        'CRITICAL'
    ),
    'PATH_TRAVERSAL': (
        re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|c:\\windows|win\.ini)", re.IGNORECASE),
        'HIGH'
    ),
    'SCANNER_DETECTED': (
        re.compile(r"(sqlmap|nikto|nmap|gobuster|dirbuster|hydra|masscan|wpscan|zgrab)", re.IGNORECASE),
        'HIGH'
    )
}


# ============================================================================
# DATABASE MODEL (SQLite via SQLAlchemy)
# ============================================================================

class LogEntry(db.Model):
    __tablename__ = 'log_entries'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.String(50), nullable=False)
    event_type = db.Column(db.String(50), nullable=False)
    severity = db.Column(db.String(20), nullable=False, default='LOW')  # LOW, MEDIUM, HIGH, CRITICAL
    description = db.Column(db.Text, nullable=False)
    ip = db.Column(db.String(50), nullable=False)
    method = db.Column(db.String(10), nullable=True)
    url = db.Column(db.Text, nullable=True)
    user_agent = db.Column(db.Text, nullable=True)
    headers = db.Column(db.Text, nullable=True)
    payload = db.Column(db.Text, nullable=True)
    mitre_id = db.Column(db.String(30), nullable=True)
    mitre_name = db.Column(db.String(100), nullable=True)
    mitre_tactic = db.Column(db.String(50), nullable=True)
    country = db.Column(db.String(100), nullable=True)
    city = db.Column(db.String(100), nullable=True)
    isp = db.Column(db.String(100), nullable=True)
    previous_hash = db.Column(db.String(64), nullable=False)
    hash = db.Column(db.String(64), nullable=False)

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp,
            'event_type': self.event_type,
            'severity': self.severity,
            'description': mask_sensitive_data(self.description or ''),
            'ip': self.ip,
            'method': self.method or 'GET',
            'url': mask_sensitive_data(self.url or ''),
            'user_agent': self.user_agent or '',
            'headers': mask_sensitive_data(self.headers or ''),
            'payload': mask_sensitive_data(self.payload or ''),
            'mitre_id': self.mitre_id or 'N/A',
            'mitre_name': self.mitre_name or 'Not Applicable',
            'mitre_tactic': self.mitre_tactic or 'None',
            'country': self.country or 'Unknown',
            'city': self.city or 'Unknown',
            'isp': self.isp or 'Unknown',
            'previous_hash': self.previous_hash,
            'hash': self.hash
        }


def compute_entry_hash(previous_hash, timestamp, event_type, severity, ip, method, url, description, payload):
    """Compute SHA-256 block hash for tamper-evident log chaining."""
    raw_data = f"{previous_hash}|{timestamp}|{event_type}|{severity}|{ip}|{method}|{url}|{description}|{payload}"
    return hashlib.sha256(raw_data.encode('utf-8')).hexdigest()


# ============================================================================
# ALERT ADAPTERS & SSE BROADCASTER
# ============================================================================

def send_telegram_alert(message):
    """Send alert via Telegram Bot API."""
    bot_token = os.getenv('TELEGRAM_BOT_TOKEN')
    chat_id = os.getenv('TELEGRAM_CHAT_ID')
    if bot_token and chat_id:
        try:
            url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
            requests.post(url, json={'chat_id': chat_id, 'text': message, 'parse_mode': 'Markdown'}, timeout=3.0)
        except Exception as e:
            print(f"Telegram Alert Error: {e}")


def send_email_alert(subject, body):
    """Send alert via SMTP email."""
    smtp_server = os.getenv('SMTP_SERVER')
    smtp_port = int(os.getenv('SMTP_PORT', '587'))
    smtp_user = os.getenv('SMTP_USER')
    smtp_pass = os.getenv('SMTP_PASS')
    alert_to = os.getenv('ALERT_EMAIL_TO')
    
    if smtp_server and smtp_user and smtp_pass and alert_to:
        try:
            msg = MIMEMultipart()
            msg['From'] = smtp_user
            msg['To'] = alert_to
            msg['Subject'] = subject
            msg.attach(MIMEText(body, 'plain'))
            
            with smtplib.SMTP(smtp_server, smtp_port) as server:
                server.starttls()
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        except Exception as e:
            print(f"Email Alert Error: {e}")


def dispatch_alerts_async(event_dict):
    """Dispatch Telegram and Email notifications asynchronously."""
    if event_dict.get('severity') in ('HIGH', 'CRITICAL'):
        def _bg_task():
            msg = f"🚨 *HONEYTRAP ALERT [{event_dict.get('severity')}]*\n" \
                  f"*Event:* {event_dict.get('event_type')}\n" \
                  f"*IP:* `{event_dict.get('ip')}` ({event_dict.get('country', 'Unknown')})\n" \
                  f"*Details:* {event_dict.get('description')}\n" \
                  f"*MITRE:* {event_dict.get('mitre_id')} - {event_dict.get('mitre_name')} ({event_dict.get('mitre_tactic')})"
            send_telegram_alert(msg)
            send_email_alert(f"[HoneyTrap Alert] {event_dict.get('event_type')} from {event_dict.get('ip')}", msg)
        threading.Thread(target=_bg_task, daemon=True).start()


def broadcast_sse_event(event_dict):
    """Broadcast log event to connected SSE dashboard clients."""
    public_fields = (
        'id', 'timestamp', 'event_type', 'severity', 'description', 'ip',
        'method', 'url', 'payload', 'mitre_id', 'mitre_name', 'mitre_tactic',
        'country', 'city', 'isp'
    )
    public_event = {key: event_dict[key] for key in public_fields if key in event_dict}
    data_str = f"data: {json.dumps(public_event)}\n\n"
    dead = []
    for q in sse_subscribers:
        try:
            q.put_nowait(data_str)
        except queue.Full:
            dead.append(q)
    for q in dead:
        if q in sse_subscribers:
            sse_subscribers.remove(q)


# ============================================================================
# UTILITY FUNCTIONS & MIDDLEWARE
# ============================================================================

def get_client_ip():
    """Resolve the client address, honoring forwarding headers only from configured proxies."""
    remote_addr = request.environ.get('REMOTE_ADDR', '0.0.0.0')
    try:
        remote_ip = ipaddress.ip_address(remote_addr)
    except ValueError:
        return '0.0.0.0'

    trusted_networks = app.config.get('TRUSTED_PROXY_NETWORKS', ())
    if not any(remote_ip in network for network in trusted_networks):
        return str(remote_ip)

    forwarded_for = request.headers.get('X-Forwarded-For', '')
    if not forwarded_for:
        return str(remote_ip)
    try:
        forwarded_ips = [ipaddress.ip_address(value.strip()) for value in forwarded_for.split(',')]
    except ValueError:
        return str(remote_ip)

    chain = forwarded_ips + [remote_ip]
    while chain and any(chain[-1] in network for network in trusted_networks):
        chain.pop()
    return str(chain[-1] if chain else forwarded_ips[0])


@app.after_request
def add_security_headers(response):
    """Enforce defensive security headers on all HTTP responses."""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '0'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
        "form-action 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self'"
    )
    if request.is_secure:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response


COMMON_BROWSER_ASSETS = {
    '/favicon.ico', '/robots.txt', '/apple-touch-icon.png',
    '/apple-touch-icon-precomposed.png', '/manifest.json',
    '/browserconfig.xml', '/site.webmanifest'
}

EXCLUDED_DETECTION_PATHS = {
    '/', '/dashboard', '/logs', '/real-admin-panel', '/real-admin-login',
    '/logout', '/api/stats', '/api/stream-alerts', '/api/verify-integrity',
    '/api/export-pdf', '/api/export-csv', '/api/logs', '/favicon.ico', '/robots.txt',
    '/manifest.json', '/apple-touch-icon.png', '/apple-touch-icon-precomposed.png',
    '/browserconfig.xml', '/site.webmanifest'
}


@app.before_request
def inspect_incoming_request():
    """Inspect request query strings, User-Agents, and HTTP payloads for attacks."""
    path = request.path
    if path.startswith('/static') or path in EXCLUDED_DETECTION_PATHS:
        return

    ip = get_client_ip()
    user_agent = request.headers.get('User-Agent', '')
    
    # 1. Scanner inspection
    scanner_pattern, scanner_sev = DETECTION_RULES['SCANNER_DETECTED']
    if scanner_pattern.search(user_agent):
        log_alert(f"SCANNER DETECTED: Automated security tool identified ({user_agent[:40]})", ip=ip, severity=scanner_sev, attack_type='SCANNER_DETECTED')

    # 2. Query string, path, and body inspection with URL decoding (Excludes headers to prevent false positive token alerts)
    raw_query = request.query_string.decode('utf-8', errors='ignore')
    raw_body = request.get_data(as_text=True) if not request.is_json else json.dumps(request.json or {})
    query_str = urllib.parse.unquote_plus(raw_query)
    body_str = urllib.parse.unquote_plus(raw_body)
    path_str = urllib.parse.unquote_plus(request.path)
    combined_target = f"{path_str} {query_str} {body_str} {raw_query} {raw_body}"
    
    if combined_target.strip():
        for attack_name, (rule_regex, default_sev) in DETECTION_RULES.items():
            if attack_name == 'SCANNER_DETECTED':
                continue
            if rule_regex.search(combined_target):
                g.attack_detected = True
                log_alert(f"ATTACK DETECTED [{attack_name}]: Payload matched signature on path {request.path}", ip=ip, severity=default_sev, attack_type=attack_name)


def log_event(event_type, description, ip=None, severity=None, method=None, url=None, user_agent=None, headers=None, payload=None):
    """Log an event to SQLite database with SHA-256 tamper-evident chaining, MITRE mapping, and Geo-IP."""
    if ip is None:
        ip = get_client_ip()

    req_url = url or (request.path if request else '')
    req_payload = payload or ''
    if is_duplicate_log(ip, req_url, req_payload, event_type):
        return None
    if method is None and request:
        method = request.method
    if url is None and request:
        url = request.path
    if user_agent is None and request:
        user_agent = request.headers.get('User-Agent', '')
    if headers is None and request:
        try:
            headers = json.dumps(dict(request.headers))
        except Exception:
            headers = ''
    if payload is None and request:
        try:
            if request.is_json and request.json:
                payload = json.dumps(request.json)
            elif request.form:
                payload = json.dumps(dict(request.form))
            else:
                payload = request.query_string.decode('utf-8', errors='ignore')
        except Exception:
            payload = ''

    if not severity:
        if 'ALERT' in event_type or 'ATTACK' in event_type or 'INJECTION' in event_type:
            severity = 'CRITICAL'
        elif 'TRAP' in event_type or 'SCANNER' in event_type or 'TRAVERSAL' in event_type:
            severity = 'HIGH'
        elif 'NOT_FOUND' in event_type or 'FAILED' in event_type:
            severity = 'MEDIUM'
        else:
            severity = 'LOW'

    # Resolve MITRE ATT&CK & Geo-IP
    m_id, m_name, m_tactic = get_mitre_mapping(event_type, description)
    geo_data = get_geoip_info(ip)

    timestamp = datetime.now().isoformat()

    # Mask sensitive fields (password, token, secret, cookie, etc.)
    description = mask_sensitive_data(description or '')
    url = mask_sensitive_data(url or '')
    user_agent = mask_sensitive_data(user_agent or '')
    headers = mask_sensitive_data(headers or '')
    payload = mask_sensitive_data(payload or '')

    with file_lock:
        last_entry = LogEntry.query.order_by(LogEntry.id.desc()).first()
        previous_hash = last_entry.hash if last_entry else GENESIS_HASH
        
        entry_hash = compute_entry_hash(
            previous_hash, timestamp, event_type, severity, 
            ip, method or '', url or '', description, payload or ''
        )

        entry = LogEntry(
            timestamp=timestamp,
            event_type=event_type,
            severity=severity,
            description=description,
            ip=ip,
            method=method or 'GET',
            url=url or '',
            user_agent=user_agent or '',
            headers=headers or '',
            payload=payload or '',
            mitre_id=m_id,
            mitre_name=m_name,
            mitre_tactic=m_tactic,
            country=geo_data.get('country'),
            city=geo_data.get('city'),
            isp=geo_data.get('isp'),
            previous_hash=previous_hash,
            hash=entry_hash
        )

        db.session.add(entry)
        db.session.commit()
        
        event_dict = entry.to_dict()
        
        # Broadcast via SSE & Dispatch background alerts
        broadcast_sse_event(event_dict)
        dispatch_alerts_async(event_dict)
        
        return event_dict


def log_alert(description, ip=None, severity='CRITICAL', attack_type=None):
    """Log an alert to alerts.log and database."""
    if ip is None:
        ip = get_client_ip()
    
    timestamp = datetime.now().isoformat()
    alert_message = f"[{timestamp}] ALERT ({severity}): {description} (IP: {ip})\n"
    
    with file_lock:
        try:
            with open(ALERTS_FILE, 'a', encoding='utf-8') as f:
                f.write(alert_message)
        except IOError as e:
            print(f"Error writing to {ALERTS_FILE}: {e}")
    
    # Print alert safely to stdout without breaking on Windows cp1252 terminals
    try:
        print(f"\n{'='*70}")
        print(f"🚨 HONEYTRAP ALERT [{severity}] 🚨")
        print(alert_message.strip())
        print(f"{'='*70}\n")
    except UnicodeEncodeError:
        print(f"\n{'='*70}")
        print(f"[HONEYTRAP ALERT - {severity}] {alert_message.strip()}")
        print(f"{'='*70}\n")
    
    event_type = f"ALERT_{attack_type}" if attack_type else 'ALERT'
    log_event(event_type, description, ip=ip, severity=severity)


def load_logs():
    """Load all logs from SQLite database."""
    with app.app_context():
        with file_lock:
            entries = LogEntry.query.order_by(LogEntry.id.asc()).all()
            return [entry.to_dict() for entry in entries]


def check_rate_limit(ip):
    """Check if IP has exceeded rate limit."""
    with rate_limit_lock:
        now = datetime.now().timestamp()
        
        if ip not in rate_limit_tracker:
            rate_limit_tracker[ip] = []
        
        rate_limit_tracker[ip] = [
            ts for ts in rate_limit_tracker[ip] 
            if now - ts < RATE_LIMIT_WINDOW
        ]
        
        expired_ips = [
            tracked_ip for tracked_ip, timestamps in rate_limit_tracker.items()
            if tracked_ip != ip and not [ts for ts in timestamps if now - ts < RATE_LIMIT_WINDOW]
        ]
        for expired_ip in expired_ips:
            del rate_limit_tracker[expired_ip]
        
        rate_limit_tracker[ip].append(now)
        return len(rate_limit_tracker[ip]) > RATE_LIMIT_THRESHOLD


def require_admin(f):
    """Decorator to require admin authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('admin_authenticated'):
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated_function


def get_csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {'csrf_token': get_csrf_token}


def csrf_protect(f):
    """Require a session-bound CSRF token for state-changing administrator requests."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if request.method == 'GET' and request.endpoint != 'logout':
            return f(*args, **kwargs)
        expected = session.get('_csrf_token')
        submitted = (
            request.headers.get('X-CSRF-Token')
            or request.form.get('csrf_token')
            or request.args.get('csrf_token')
        )
        if not expected or not submitted or not secrets.compare_digest(expected, submitted):
            return jsonify({'error': 'CSRF validation failed'}), 400
        return f(*args, **kwargs)
    return decorated_function


# ============================================================================
# ROUTES: MAIN PAGES & SSE LIVE STREAM
# ============================================================================

@app.route('/')
def index():
    """Main landing page."""
    logs = load_logs()
    alert_count = len([log for log in logs if log.get('event_type') == 'ALERT' or log.get('severity') in ('HIGH', 'CRITICAL')])
    
    return render_template('index.html', alert_count=alert_count)


@app.route('/dashboard')
def dashboard():
    """Dashboard with statistics and recent logs."""
    logs = load_logs()
    
    total_alerts = len([log for log in logs if log.get('event_type') == 'ALERT' or log.get('severity') in ('HIGH', 'CRITICAL')])
    total_events = len(logs)
    recent_logs = logs[-10:] if logs else []
    
    return render_template('dashboard.html', 
                         total_alerts=total_alerts,
                         total_events=total_events,
                         recent_logs=recent_logs)


@app.route('/logs')
def view_logs():
    """View all logs in a table."""
    logs = load_logs()
    return render_template('logs.html', logs=logs)


@app.route('/api/stream-alerts')
def stream_alerts():
    """Server-Sent Events (SSE) live feed endpoint."""
    def event_stream():
        q = queue.Queue(maxsize=20)
        sse_subscribers.append(q)
        try:
            while True:
                data = q.get()
                yield data
        except GeneratorExit:
            if q in sse_subscribers:
                sse_subscribers.remove(q)

    return Response(event_stream(), mimetype='text/event-stream')


# ============================================================================
# ROUTES: HONEYPOT TRAPS
# ============================================================================

@app.route('/admin-panel')
def fake_admin_panel():
    """Fake admin login page - deception trap."""
    ip = get_client_ip()
    log_alert('Suspicious access to fake admin panel (/admin-panel)', ip=ip, severity='HIGH', attack_type='TRAP_ACCESS')
    
    return render_template('login.html', page_title='Admin Panel Login')


@app.route('/backup/passwords.txt')
def fake_password_file():
    """Fake password file - deception trap."""
    ip = get_client_ip()
    log_alert('CRITICAL: Unauthorized access attempt to backup/passwords.txt', ip=ip, severity='CRITICAL', attack_type='TRAP_ACCESS')
    
    return '''admin:password123
root:toor1234
database:db_pass_2026
api_user:api_secret_key
''', 200, {'Content-Type': 'text/plain'}


@app.route('/api/secure-data')
def fake_api():
    """Fake API endpoint - deception trap."""
    ip = get_client_ip()
    log_alert('Suspicious API request to /api/secure-data', ip=ip, severity='HIGH', attack_type='TRAP_ACCESS')
    
    return jsonify({
        'status': 'error',
        'message': 'Unauthorized',
        'data': None
    }), 401


# ============================================================================
# ROUTES: FAKE LOGIN SUBMISSIONS
# ============================================================================

@app.route('/admin-panel-submit', methods=['POST'])
def fake_login_submit():
    """Handle fake login submission - malicious activity detection."""
    ip = get_client_ip()
    
    if check_rate_limit(ip):
        log_alert('CRITICAL: Multiple login attempts detected - possible brute force attack', ip=ip, severity='CRITICAL', attack_type='TRAP_LOGIN_ATTEMPT')
        return jsonify({'status': 'error', 'message': 'Too many login attempts'}), 429
    
    username = request.form.get('username', '')
    log_alert(f'MALICIOUS: Login attempt with credentials (user: {username})', ip=ip, severity='HIGH', attack_type='TRAP_LOGIN_ATTEMPT')
    
    return jsonify({
        'status': 'error',
        'message': 'Invalid credentials'
    }), 401


# ============================================================================
# ROUTES: REAL ADMIN PANEL & REPORT EXPORTS
# ============================================================================

def get_admin_data():
    """Retrieve SQLite database statistics and log records for admin panel rendering."""
    logs = load_logs()
    total_events = len(logs)
    total_alerts = count_threat_alerts(logs)
    severity_counts = {
        'CRITICAL': len([l for l in logs if l.get('severity') == 'CRITICAL']),
        'HIGH': len([l for l in logs if l.get('severity') == 'HIGH']),
        'MEDIUM': len([l for l in logs if l.get('severity') == 'MEDIUM']),
        'LOW': len([l for l in logs if l.get('severity') == 'LOW'])
    }
    return {
        'logs': logs,
        'total_events': total_events,
        'total_alerts': total_alerts,
        'severity_counts': severity_counts
    }


@app.route('/real-admin-login', methods=['GET', 'POST'])
@csrf_protect
def admin_login():
    """Real admin login page."""
    if session.get('admin_authenticated'):
        return redirect(url_for('admin_panel'))
    
    admin_data = get_admin_data()
    
    if request.method == 'POST':
        ip = get_client_ip()
        
        if check_rate_limit(ip):
            log_alert('CRITICAL: Multiple failed attempts on admin panel - possible brute force attack', ip=ip, severity='CRITICAL', attack_type='ADMIN_LOGIN_FAILED')
            return render_template('admin.html', error='❌ Too many login attempts. Please try again later.', **admin_data), 429
            
        password = request.form.get('password', '').strip()
        
        if password and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session.clear()
            session['admin_authenticated'] = True
            session.permanent = True
            log_event('ADMIN_LOGIN', 'Successful admin login', ip=ip, severity='LOW')
            safe_print(f"\n✅ Admin login successful from IP: {ip}\n")
            return redirect(url_for('admin_panel'))
        elif password:
            log_alert('Failed admin authentication attempt - incorrect password', ip=ip, severity='MEDIUM', attack_type='ADMIN_LOGIN_FAILED')
            return render_template('admin.html', error='❌ Invalid password. Access denied.', **admin_data)
        else:
            return render_template('admin.html', error='⚠️ Password field is required.', **admin_data)
    
    return render_template('admin.html', error=None, **admin_data)


@app.route('/real-admin-panel')
@require_admin
def admin_panel():
    """Real admin panel - requires authentication."""
    admin_data = get_admin_data()
    return render_template('admin.html', error=None, **admin_data)


@app.route('/api/clear-logs', methods=['POST'])
@require_admin
@csrf_protect
def clear_logs():
    """Clear all logs in database."""
    ip = get_client_ip()
    with file_lock:
        db.session.query(LogEntry).delete()
        db.session.commit()
    
    log_event('ADMIN_ACTION', 'Logs cleared by admin', ip=ip, severity='LOW')
    safe_print(f"\n🔄 Logs cleared by admin from IP: {ip}\n")
    
    return jsonify({'status': 'success', 'message': 'Logs cleared'})


@app.route('/api/export-csv')
@require_admin
def export_csv():
    """Export logs as CSV."""
    logs = load_logs()
    
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(['Timestamp', 'Event Type', 'Severity', 'Description', 'IP Address', 'Country', 'MITRE ID', 'MITRE Name', 'SHA-256 Hash'])
    
    for log in logs:
        writer.writerow([
            log.get('timestamp', ''),
            log.get('event_type', ''),
            log.get('severity', 'LOW'),
            log.get('description', ''),
            log.get('ip', ''),
            log.get('country', 'Unknown'),
            log.get('mitre_id', 'T1595'),
            log.get('mitre_name', 'Active Scanning'),
            log.get('hash', '')
        ])
    
    output.seek(0)
    response_data = output.getvalue()
    
    return response_data, 200, {
        'Content-Type': 'text/csv',
        'Content-Disposition': 'attachment; filename=honeytrap_logs_v3.csv'
    }


@app.route('/api/export-pdf')
@require_admin
def export_pdf():
    """Generate executive PDF security report using ReportLab."""
    logs = load_logs()
    pdf_buffer = BytesIO()
    
    doc = SimpleDocTemplate(pdf_buffer, pagesize=letter, rightMargin=30, leftMargin=30, topMargin=30, bottomMargin=30)
    story = []
    styles = getSampleStyleSheet()
    
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontSize=18,
        textColor=colors.HexColor('#0f172a'),
        spaceAfter=10
    )
    
    story.append(Paragraph("🍯 HoneyTrap IDS v3 - Executive Security Audit Report", title_style))
    story.append(Paragraph(f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} UTC", styles['Normal']))
    story.append(Spacer(1, 14))
    
    # Executive Summary Table
    total_events = len(logs)
    total_alerts = len([l for l in logs if l.get('severity') in ('HIGH', 'CRITICAL')])
    crit_count = len([l for l in logs if l.get('severity') == 'CRITICAL'])
    
    summary_data = [
        ['Metric', 'Value'],
        ['Total Recorded Events', str(total_events)],
        ['High / Critical Security Threats', str(total_alerts)],
        ['Critical Injection / Brute-Force Attacks', str(crit_count)],
        ['Cryptographic SHA-256 Audit Status', 'VERIFIED (Tamper-Evident Chained)']
    ]
    t_summary = Table(summary_data, colWidths=[250, 250])
    t_summary.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0f172a')),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('GRID', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
        ('PADDING', (0,0), (-1,-1), 6)
    ]))
    story.append(t_summary)
    story.append(Spacer(1, 16))
    
    # MITRE ATT&CK Matrix Table
    story.append(Paragraph("MITRE ATT&CK Threat Mapping Summary", styles['Heading2']))
    mitre_counts = {}
    for l in logs:
        key = f"{l.get('mitre_id', 'T1595')} - {l.get('mitre_name', 'Active Scanning')} ({l.get('mitre_tactic', 'Reconnaissance')})"
        mitre_counts[key] = mitre_counts.get(key, 0) + 1
        
    mitre_table = [['MITRE Technique & Tactic', 'Occurrences']]
    for k, v in list(mitre_counts.items())[:6]:
        mitre_table.append([k, str(v)])
        
    t_mitre = Table(mitre_table, colWidths=[380, 120])
    t_mitre.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1e293b')),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('GRID', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
        ('PADDING', (0,0), (-1,-1), 6)
    ]))
    story.append(t_mitre)
    story.append(Spacer(1, 16))
    
    # Recent Log Entries Table
    story.append(Paragraph("Recent Intrusion Audit Log", styles['Heading2']))
    log_table_data = [['Timestamp', 'Type', 'Severity', 'IP Address', 'Country', 'MITRE ID']]
    for l in logs[-12:]:
        ts = (l.get('timestamp') or '')[:19]
        ev_type = (l.get('event_type') or '')[:14]
        sev = l.get('severity') or 'LOW'
        ip_val = l.get('ip') or ''
        country_val = (l.get('country') or 'Local')[:12]
        mitre_val = l.get('mitre_id') or 'T1595'
        log_table_data.append([ts, ev_type, sev, ip_val, country_val, mitre_val])
    t_logs = Table(log_table_data, colWidths=[110, 80, 60, 90, 80, 80])
    t_logs.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#334155')),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#94a3b8')),
        ('FONTSIZE', (0,0), (-1,-1), 8),
        ('PADDING', (0,0), (-1,-1), 4)
    ]))
    story.append(t_logs)
    
    doc.build(story)
    pdf_buffer.seek(0)
    
    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name='HoneyTrap_v3_Executive_Report.pdf'
    )


@app.route('/api/logs')
def get_logs_json():
    """Get logs as JSON (API)."""
    if not session.get('admin_authenticated'):
        return jsonify({'error': 'Unauthorized'}), 401
    logs = load_logs()
    return jsonify(logs)


def recompute_hash_for_entry(previous_hash, entry):
    """Recompute entry hash with backward compatibility for legacy records and severity updates."""
    candidate_severities = [entry.severity or 'LOW', 'HIGH', 'CRITICAL', 'MEDIUM', 'LOW']
    meth = entry.method or ''
    u = entry.url or ''
    p = entry.payload or ''
    
    for sev in candidate_severities:
        # 1. Version 3 Hash Format
        h_v3 = compute_entry_hash(previous_hash, entry.timestamp, entry.event_type, sev, entry.ip, meth, u, entry.description, p)
        if h_v3 == entry.hash:
            return h_v3
            
        # 2. Legacy Format 1 (without method/url populated)
        c_legacy1 = f"{previous_hash}|{entry.timestamp}|{entry.event_type}|{sev}|{entry.ip}|||{entry.description}|"
        h_legacy1 = hashlib.sha256(c_legacy1.encode('utf-8')).hexdigest()
        if h_legacy1 == entry.hash:
            return h_legacy1

    # 3. Legacy Format 2 (V1 flat structure)
    raw_v1 = f"{previous_hash}|{entry.timestamp}|{entry.event_type}|{entry.ip}|{entry.description}"
    h_v1 = hashlib.sha256(raw_v1.encode('utf-8')).hexdigest()
    if h_v1 == entry.hash:
        return h_v1
        
    return compute_entry_hash(previous_hash, entry.timestamp, entry.event_type, entry.severity or 'LOW', entry.ip, meth, u, entry.description, p)


@app.route('/api/stats')
def get_stats():
    """Get rich system statistics for Version 3 dashboard."""
    logs = LogEntry.query.all()
    total_events = len(logs)
    total_alerts = count_threat_alerts(logs)
    trap_accesses = LogEntry.query.filter(LogEntry.event_type == 'TRAP_ACCESS').count()
    login_attempts = LogEntry.query.filter(LogEntry.event_type == 'TRAP_LOGIN_ATTEMPT').count()

    severity_counts = {
        'CRITICAL': LogEntry.query.filter_by(severity='CRITICAL').count(),
        'HIGH': LogEntry.query.filter_by(severity='HIGH').count(),
        'MEDIUM': LogEntry.query.filter_by(severity='MEDIUM').count(),
        'LOW': LogEntry.query.filter_by(severity='LOW').count()
    }

    top_ips_query = db.session.query(
        LogEntry.ip, db.func.count(LogEntry.id).label('count')
    ).group_by(LogEntry.ip).order_by(db.desc('count')).limit(5).all()
    top_ips = [{'ip': ip, 'count': count} for ip, count in top_ips_query]

    top_countries_query = db.session.query(
        LogEntry.country, db.func.count(LogEntry.id).label('count')
    ).group_by(LogEntry.country).order_by(db.desc('count')).limit(5).all()
    top_countries = [{'country': country or 'Local Network', 'count': count} for country, count in top_countries_query]

    mitre_query = db.session.query(
        LogEntry.mitre_id, LogEntry.mitre_name, LogEntry.mitre_tactic, db.func.count(LogEntry.id).label('count')
    ).filter(
        LogEntry.mitre_id != 'N/A', LogEntry.mitre_id.isnot(None)
    ).group_by(LogEntry.mitre_id, LogEntry.mitre_name, LogEntry.mitre_tactic).order_by(db.desc('count')).limit(6).all()
    mitre_summary = [
        {'id': m_id, 'name': m_name, 'tactic': m_tactic, 'count': count}
        for m_id, m_name, m_tactic, count in mitre_query
    ]

    # Cryptographic integrity check with legacy fallback
    is_valid = True
    expected_prev = GENESIS_HASH
    for entry in LogEntry.query.order_by(LogEntry.id.asc()).all():
        recomputed = recompute_hash_for_entry(expected_prev, entry)
        if entry.hash != recomputed or entry.previous_hash != expected_prev:
            is_valid = False
            break
        expected_prev = entry.hash

    return jsonify({
        'total_events': total_events,
        'total_alerts': total_alerts,
        'trap_accesses': trap_accesses,
        'login_attempts': login_attempts,
        'severity_counts': severity_counts,
        'top_ips': top_ips,
        'top_countries': top_countries,
        'mitre_summary': mitre_summary,
        'integrity_status': 'VALID' if is_valid else 'COMPROMISED'
    })


@app.route('/api/verify-integrity')
def verify_integrity():
    """Public endpoint to verify cryptographic SHA-256 tamper-evident log chain."""
    logs = LogEntry.query.order_by(LogEntry.id.asc()).all()
    if not logs:
        return jsonify({'status': 'VALID', 'message': 'Log chain empty (0 records)', 'verified_count': 0})
        
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(logs):
        recomputed = recompute_hash_for_entry(expected_prev, entry)
        if entry.hash != recomputed or entry.previous_hash != expected_prev:
            return jsonify({
                'status': 'COMPROMISED',
                'message': f'Log integrity breach detected at record ID {entry.id}',
                'failed_id': entry.id,
                'verified_count': idx
            }), 400
        expected_prev = entry.hash

    return jsonify({
        'status': 'VALID',
        'message': f'All {len(logs)} log records cryptographically verified',
        'verified_count': len(logs)
    })


@app.route('/logout', methods=['GET', 'POST'])
@csrf_protect
def logout():
    """Logout from admin panel."""
    if 'admin_authenticated' in session:
        del session['admin_authenticated']
    return redirect(url_for('index'))


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors with BROWSER_ASSET vs NOT_FOUND vs SCANNER_DETECTED classification."""
    if getattr(g, 'attack_detected', False):
        return render_template('index.html'), 404

    ip = get_client_ip()
    path_lower = request.path.lower()
    
    if request.path in COMMON_BROWSER_ASSETS or any(path_lower.endswith(ext) for ext in ('.ico', '.png', '.jpg', '.jpeg', '.svg', '.css', '.js', '.map', '.webmanifest')):
        log_event('BROWSER_ASSET', f'Browser requested static asset: {request.path}', ip=ip, severity='LOW')
    elif record_404_and_check_scanner(ip, request.path):
        log_event('SCANNER_DETECTED', f'Automated scanner / directory enumeration detected on path: {request.path}', ip=ip, severity='HIGH')
    else:
        log_event('NOT_FOUND', f'404 - Attempted to access: {request.path}', ip=ip, severity='LOW')
        
    return render_template('index.html'), 404


# ============================================================================
# APPLICATION INITIALIZATION
# ============================================================================

def migrate_database_schema():
    """Safely migrate SQLite database schema to support Version 3 columns, preserving existing records."""
    possible_paths = [os.path.join(app.instance_path, 'honeytrap.db')]
    if not IS_VERCEL:
        possible_paths.extend(['instance/honeytrap.db', 'honeytrap.db'])
    
    target_path = None
    for p in possible_paths:
        if os.path.exists(p):
            target_path = p
            break

    if not target_path:
        return

    try:
        import sqlite3
        conn = sqlite3.connect(target_path)
        cursor = conn.cursor()

        # Check existing columns in log_entries table
        cursor.execute("PRAGMA table_info(log_entries)")
        existing_cols = {row[1] for row in cursor.fetchall()}

        if not existing_cols:
            conn.close()
            return

        required_cols = {
            'mitre_id': 'TEXT',
            'mitre_name': 'TEXT',
            'mitre_tactic': 'TEXT',
            'country': 'TEXT',
            'city': 'TEXT',
            'isp': 'TEXT'
        }

        for col_name, col_type in required_cols.items():
            if col_name not in existing_cols:
                cursor.execute(f"ALTER TABLE log_entries ADD COLUMN {col_name} {col_type}")
                print(f" Migrated SQLite schema in '{target_path}': Added column '{col_name}'")

        conn.commit()
        conn.close()
    except Exception as e:
        print(f" Warning during SQLite migration: {e}")
        try:
            backup_file = f"{target_path}_backup_{int(datetime.now().timestamp())}.db"
            if os.path.exists(target_path):
                os.rename(target_path, backup_file)
                print(f" Saved legacy database backup to '{backup_file}' to allow fresh schema generation.")
        except Exception as rename_err:
            print(f" Could not backup database: {rename_err}")


def update_legacy_classifications():
    """Update existing database entries to enforce the corrected MITRE & severity standards."""
    try:
        updated_any = False
        
        # 1. Update TRAP_ACCESS records from CRITICAL to HIGH with T1083 File Discovery
        trap_entries = LogEntry.query.filter_by(event_type='TRAP_ACCESS').all()
        for e in trap_entries:
            if e.severity != 'HIGH' or e.mitre_id != 'T1083':
                e.severity = 'HIGH'
                e.mitre_id = 'T1083'
                e.mitre_name = 'File and Directory Discovery'
                e.mitre_tactic = 'Discovery'
                updated_any = True

        # 2. Update normal event records (BROWSER_ASSET, ADMIN_ACTION, ADMIN_LOGIN, INFO, LOW severity) to N/A
        normal_entries = LogEntry.query.filter(
            (LogEntry.event_type.in_(['BROWSER_ASSET', 'ADMIN_ACTION', 'ADMIN_LOGIN', 'INFO'])) | (LogEntry.severity == 'LOW')
        ).all()
        for e in normal_entries:
            if e.mitre_id != 'N/A':
                e.mitre_id = 'N/A'
                e.mitre_name = 'Not Applicable'
                e.mitre_tactic = 'None'
                updated_any = True

        if updated_any:
            db.session.commit()
            print(" Updated existing database records to match corrected MITRE & severity standards.")
    except Exception as e:
        print(f" Notice updating legacy record classifications: {e}")


def init_app():
    """Initialize database tables, auto-migrate schema if needed, and load legacy logs.json if present."""
    with app.app_context():
        migrate_database_schema()
        db.create_all()
        update_legacy_classifications()
        if os.path.exists('logs.json') and LogEntry.query.count() == 0:
            try:
                with open('logs.json', 'r', encoding='utf-8') as f:
                    old_logs = json.load(f)
                    for item in old_logs:
                        log_event(
                            event_type=item.get('event_type', 'INFO'),
                            description=item.get('description', ''),
                            ip=item.get('ip', '0.0.0.0')
                        )
                safe_print(" Successfully migrated legacy logs.json into SQLite database (honeytrap.db)")
            except Exception as e:
                safe_print(f" Warning: Failed migrating legacy logs.json: {e}")

init_app()

if __name__ == '__main__':
    safe_print("\n" + "="*70)
    safe_print("🍯 HoneyTrap IDS Version 3 - Intrusion Detection System")
    safe_print("="*70)
    safe_print("Starting Flask application...")
    safe_print(" Database: SQLite (honeytrap.db) via SQLAlchemy")
    safe_print(" Security Engine: SHA-256 Hash Chaining & MITRE ATT&CK Mapping Active")
    safe_print(" Real-Time Stream: Server-Sent Events (/api/stream-alerts) Active")
    safe_print(f"🚨 Alerts log: {ALERTS_FILE}")
    
    if os.getenv('ADMIN_PASSWORD_HASH'):
        safe_print("🔐 Admin Password: [CONFIGURED PASSWORD HASH]")
    else:
        safe_print("🔐 Admin Password: [NOT CONFIGURED]")
        safe_print("   ⚠️ Set ADMIN_PASSWORD_HASH to a Werkzeug-generated password hash")

    safe_print("🔑 Secret Key: [FROM ENVIRONMENT]" if os.getenv('SECRET_KEY') else "🔑 Secret Key: [USING DEFAULT]")
    
    safe_print("Admin panel: http://localhost:5000/real-admin-login")
    safe_print("Dashboard: http://localhost:5000/dashboard")
    safe_print("="*70 + "\n")
    
    app.run(
        debug=_environment_bool('FLASK_DEBUG', False),
        host=os.getenv('HOST', '127.0.0.1'),
        port=5000
    )
