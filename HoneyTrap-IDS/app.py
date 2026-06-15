from flask import Flask, render_template, request, redirect, url_for, jsonify, send_file, session
from datetime import datetime, timedelta
from functools import wraps
import json
import os
import csv
from io import StringIO
import hashlib

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'honeytrap-secret-key-2024')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = False  # Set True in production with HTTPS
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)

# Configuration
ADMIN_PASSWORD = os.getenv('ADMIN_PASSWORD', 'admin123')
LOGS_FILE = 'logs.json'
ALERTS_FILE = 'alerts.log'
RATE_LIMIT_THRESHOLD = 5  # requests per minute
RATE_LIMIT_WINDOW = 60  # seconds

# In-memory rate limiting (IP -> [(timestamp, count)])
rate_limit_tracker = {}


# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def get_client_ip():
    """Get client IP address from request."""
    if request.environ.get('HTTP_X_FORWARDED_FOR'):
        return request.environ.get('HTTP_X_FORWARDED_FOR').split(',')[0]
    return request.environ.get('REMOTE_ADDR', '0.0.0.0')


def log_event(event_type, description, ip=None):
    """Log an event to logs.json."""
    if ip is None:
        ip = get_client_ip()
    
    event = {
        'timestamp': datetime.now().isoformat(),
        'event_type': event_type,
        'description': description,
        'ip': ip
    }
    
    # Load existing logs
    logs = load_logs()
    logs.append(event)
    
    # Save logs
    with open(LOGS_FILE, 'w') as f:
        json.dump(logs, f, indent=2)
    
    return event


def log_alert(description, ip=None):
    """Log an alert to alerts.log and print it."""
    if ip is None:
        ip = get_client_ip()
    
    timestamp = datetime.now().isoformat()
    alert_message = f"[{timestamp}] ALERT: {description} (IP: {ip})\n"
    
    # Append to alerts.log
    with open(ALERTS_FILE, 'a') as f:
        f.write(alert_message)
    
    # Print alert
    print(f"\n{'='*70}")
    print(f"🚨 HONEYTRAP ALERT 🚨")
    print(alert_message.strip())
    print(f"{'='*70}\n")
    
    # Log event
    log_event('ALERT', description, ip)


def load_logs():
    """Load logs from JSON file."""
    if os.path.exists(LOGS_FILE):
        try:
            with open(LOGS_FILE, 'r') as f:
                return json.load(f)
        except:
            return []
    return []


def check_rate_limit(ip):
    """Check if IP has exceeded rate limit."""
    now = datetime.now().timestamp()
    
    if ip not in rate_limit_tracker:
        rate_limit_tracker[ip] = []
    
    # Remove old entries outside the time window
    rate_limit_tracker[ip] = [
        ts for ts in rate_limit_tracker[ip] 
        if now - ts < RATE_LIMIT_WINDOW
    ]
    
    # Add current request
    rate_limit_tracker[ip].append(now)
    
    # Check if limit exceeded
    return len(rate_limit_tracker[ip]) > RATE_LIMIT_THRESHOLD


def require_admin(f):
    """Decorator to require admin authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('admin_authenticated'):
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated_function


# ============================================================================
# ROUTES: MAIN PAGES
# ============================================================================

@app.route('/')
def index():
    """Main landing page."""
    logs = load_logs()
    alert_count = len([log for log in logs if log.get('event_type') == 'ALERT'])
    
    return render_template('index.html', alert_count=alert_count)


@app.route('/dashboard')
def dashboard():
    """Dashboard with statistics and recent logs."""
    logs = load_logs()
    
    # Calculate statistics
    total_alerts = len([log for log in logs if log.get('event_type') == 'ALERT'])
    total_events = len(logs)
    
    # Get recent logs (last 10)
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


# ============================================================================
# ROUTES: HONEYPOT TRAPS
# ============================================================================

@app.route('/admin-panel')
def fake_admin_panel():
    """Fake admin login page - deception trap."""
    ip = get_client_ip()
    log_event('TRAP_ACCESS', 'Accessed fake admin panel at /admin-panel', ip)
    log_alert('Suspicious access to fake admin panel (/admin-panel)', ip)
    
    return render_template('login.html', page_title='Admin Panel Login')


@app.route('/backup/passwords.txt')
def fake_password_file():
    """Fake password file - deception trap."""
    ip = get_client_ip()
    log_event('TRAP_ACCESS', 'Attempted to access fake password file (/backup/passwords.txt)', ip)
    log_alert('CRITICAL: Unauthorized access attempt to backup/passwords.txt', ip)
    
    return '''admin:password123
root:toor1234
database:db_pass_2024
api_user:api_secret_key
''', 200, {'Content-Type': 'text/plain'}


@app.route('/api/secure-data')
def fake_api():
    """Fake API endpoint - deception trap."""
    ip = get_client_ip()
    log_event('TRAP_ACCESS', 'Attempted API call to /api/secure-data', ip)
    log_alert('Suspicious API request to /api/secure-data', ip)
    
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
    
    # Check rate limiting
    if check_rate_limit(ip):
        log_event('TRAP_LOGIN_ATTEMPT', 'Rate limit exceeded for fake login', ip)
        log_alert('CRITICAL: Multiple login attempts detected - possible brute force attack', ip)
        return jsonify({'status': 'error', 'message': 'Too many login attempts'}), 429
    
    username = request.form.get('username', '')
    password = request.form.get('password', '')
    
    log_event('TRAP_LOGIN_ATTEMPT', f'Fake login attempt - username: {username}', ip)
    log_alert(f'MALICIOUS: Login attempt with credentials (user: {username})', ip)
    
    return jsonify({
        'status': 'error',
        'message': 'Invalid credentials'
    }), 401


# ============================================================================
# ROUTES: REAL ADMIN PANEL
# ============================================================================

@app.route('/real-admin-login', methods=['GET', 'POST'])
def admin_login():
    """Real admin login page."""
    # If already authenticated, redirect to panel
    if session.get('admin_authenticated'):
        return redirect(url_for('admin_panel'))
    
    if request.method == 'POST':
        password = request.form.get('password', '').strip()
        ip = get_client_ip()
        
        if password and password == ADMIN_PASSWORD:
            # Store authentication in session
            session['admin_authenticated'] = True
            log_event('ADMIN_LOGIN', 'Successful admin login', ip)
            print(f"\n✅ Admin login successful from IP: {ip}\n")
            return redirect(url_for('admin_panel'))
        elif password:
            # Invalid password - log as alert
            log_event('ADMIN_LOGIN_FAILED', f'Failed admin login attempt with incorrect password', ip)
            log_alert(f'Failed admin authentication attempt - incorrect password', ip)
            return render_template('admin.html', error='❌ Invalid password. Access denied.', logs=[], 
                                  total_alerts=0, total_events=0)
        else:
            # Empty password
            return render_template('admin.html', error='⚠️ Password field is required.', logs=[], 
                                  total_alerts=0, total_events=0)
    
    return render_template('admin.html', error=None, logs=[], 
                          total_alerts=0, total_events=0)


@app.route('/real-admin-panel')
@require_admin
def admin_panel():
    """Real admin panel - requires authentication."""
    logs = load_logs()
    total_alerts = len([log for log in logs if log.get('event_type') == 'ALERT'])
    total_events = len(logs)
    
    return render_template('admin.html', error=None, logs=logs, 
                          total_alerts=total_alerts, 
                          total_events=total_events)


@app.route('/api/clear-logs', methods=['POST'])
@require_admin
def clear_logs():
    """Clear all logs."""
    ip = get_client_ip()
    with open(LOGS_FILE, 'w') as f:
        json.dump([], f)
    
    log_event('ADMIN_ACTION', 'Logs cleared by admin', ip)
    print(f"\n🔄 Logs cleared by admin from IP: {ip}\n")
    
    return jsonify({'status': 'success', 'message': 'Logs cleared'})


@app.route('/api/export-csv')
@require_admin
def export_csv():
    """Export logs as CSV."""
    logs = load_logs()
    
    # Create CSV
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(['Timestamp', 'Event Type', 'Description', 'IP Address'])
    
    for log in logs:
        writer.writerow([
            log.get('timestamp', ''),
            log.get('event_type', ''),
            log.get('description', ''),
            log.get('ip', '')
        ])
    
    # Create response
    output.seek(0)
    response_data = output.getvalue()
    
    return response_data, 200, {
        'Content-Type': 'text/csv',
        'Content-Disposition': 'attachment; filename=honeytrap_logs.csv'
    }


@app.route('/api/logs')
def get_logs_json():
    """Get logs as JSON (for API)."""
    # Only authenticated users can get all logs
    if not session.get('admin_authenticated'):
        return jsonify({'error': 'Unauthorized'}), 401
    logs = load_logs()
    return jsonify(logs)


@app.route('/api/stats')
def get_stats():
    """Get statistics as JSON (public endpoint)."""
    logs = load_logs()
    total_alerts = len([log for log in logs if log.get('event_type') == 'ALERT'])
    total_events = len(logs)
    trap_accesses = len([log for log in logs if log.get('event_type') == 'TRAP_ACCESS'])
    login_attempts = len([log for log in logs if log.get('event_type') == 'TRAP_LOGIN_ATTEMPT'])
    
    return jsonify({
        'total_events': total_events,
        'total_alerts': total_alerts,
        'trap_accesses': trap_accesses,
        'login_attempts': login_attempts
    })


@app.route('/logout')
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
    """Handle 404 errors."""
    ip = get_client_ip()
    log_event('NOT_FOUND', f'404 - Attempted to access: {request.path}', ip)
    return render_template('index.html'), 404


if __name__ == '__main__':
    print("\n" + "="*70)
    print("🍯 HoneyTrap IDS - Intrusion Detection System")
    print("="*70)
    print("Starting Flask application...")
    print(f"📊 Logs file: {LOGS_FILE}")
    print(f"🚨 Alerts file: {ALERTS_FILE}")
    
    # Authentication info (do not print literal secrets)
    if os.getenv('ADMIN_PASSWORD'):
        print("🔐 Admin Password: [FROM ENVIRONMENT VARIABLE]")
    else:
        print("🔐 Admin Password: [USING DEFAULT]")
        print("   ⚠️  To set a custom password: set the ADMIN_PASSWORD environment variable")

    print("🔑 Secret Key: [FROM ENVIRONMENT]" if os.getenv('SECRET_KEY') else "🔑 Secret Key: [USING DEFAULT]")
    
    print("Admin panel: http://localhost:5000/real-admin-login")
    print("Dashboard: http://localhost:5000/dashboard")
    print("="*70 + "\n")
    
    app.run(debug=True, host='0.0.0.0', port=5000)
