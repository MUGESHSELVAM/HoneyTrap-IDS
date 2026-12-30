"""
HoneyTrap IDS Verification & Test Suite
"""

import unittest
import os
import sys
import json
import re
import queue
import threading
import time
from unittest.mock import patch
from werkzeug.security import generate_password_hash

TEST_ADMIN_PASSWORD = 'test-admin-password-only'
os.environ['SECRET_KEY'] = 'test-secret-key-for-honeytrap-unit-tests-2026'
os.environ['ADMIN_PASSWORD_HASH'] = generate_password_hash(TEST_ADMIN_PASSWORD)
os.environ['SESSION_COOKIE_SECURE'] = 'true'

# Ensure app can be imported
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app import (
    app, db, LogEntry, ADMIN_PASSWORD_HASH, rate_limit_tracker,
    count_threat_alerts, get_admin_data, duplicate_log_tracker,
    validate_security_config, get_client_ip, broadcast_sse_event, sse_subscribers,
    _storage_configuration
)

class HoneyTrapIDSTestCase(unittest.TestCase):
    def setUp(self):
        app.config['TESTING'] = True
        app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
        app.config['SECRET_KEY'] = 'test-secret-key-for-honeytrap-unit-tests-2026'
        rate_limit_tracker.clear()
        duplicate_log_tracker.clear()
        self.app = app
        self.client = app.test_client()
        with app.app_context():
            db.create_all()

    def tearDown(self):
        with app.app_context():
            db.session.remove()
            db.drop_all()

    def _login_csrf_token(self):
        response = self.client.get('/real-admin-login')
        match = re.search(rb'<input type="hidden" name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match, 'Admin login form must contain a CSRF token')
        return match.group(1).decode('ascii')

    def test_15_local_and_vercel_database_paths(self):
        """Use the existing local SQLite URI and a writable, temporary Vercel SQLite path."""
        with patch.dict(os.environ, {}, clear=True):
            instance_path, database_uri, alerts_file = _storage_configuration()
        self.assertIsNone(instance_path)
        self.assertEqual(database_uri, 'sqlite:///honeytrap.db')
        self.assertEqual(alerts_file, 'alerts.log')

        with patch.dict(os.environ, {
            'VERCEL': '1',
            'DATABASE_URL': 'sqlite:///deployment-read-only.db'
        }, clear=True):
            with patch('app.os.makedirs') as make_directory:
                instance_path, database_uri, alerts_file = _storage_configuration()
        self.assertEqual(instance_path, '/tmp/honeytrap-ids')
        self.assertEqual(database_uri, 'sqlite:////tmp/honeytrap-ids/honeytrap.db')
        self.assertEqual(alerts_file, '/tmp/honeytrap-ids/alerts.log')
        make_directory.assert_called_once_with('/tmp/honeytrap-ids', exist_ok=True)

        with patch.dict(os.environ, {
            'VERCEL': '1',
            'DATABASE_URL': 'postgresql://db.example/app'
        }, clear=True):
            with patch('app.os.makedirs'):
                _, database_uri, _ = _storage_configuration()
        self.assertEqual(database_uri, 'postgresql://db.example/app')

    def test_01_app_startup_and_footer_branding_2026(self):
        """Test landing page, dashboard, and logs page load successfully and display © 2026 footer."""
        res_home = self.client.get('/')
        self.assertEqual(res_home.status_code, 200)
        self.assertIn(b'HoneyTrap', res_home.data)
        self.assertIn(b'2026 HoneyTrap IDS', res_home.data)

        res_dash = self.client.get('/dashboard')
        self.assertEqual(res_dash.status_code, 200)
        self.assertIn(b'Security Operations Dashboard', res_dash.data)
        self.assertIn(b'2026 HoneyTrap IDS', res_dash.data)

        res_logs = self.client.get('/logs')
        self.assertEqual(res_logs.status_code, 200)
        self.assertIn(b'Intrusion & Audit Log Repository', res_logs.data)
        self.assertIn(b'2026 HoneyTrap IDS', res_logs.data)

    def test_02_honeypot_endpoints(self):
        """Test deception trap endpoints (admin panel, password file, secure api)."""
        res_trap1 = self.client.get('/admin-panel')
        self.assertEqual(res_trap1.status_code, 200)

        res_trap2 = self.client.get('/backup/passwords.txt')
        self.assertEqual(res_trap2.status_code, 200)
        self.assertIn(b'admin:password123', res_trap2.data)

        res_trap3 = self.client.get('/api/secure-data')
        self.assertEqual(res_trap3.status_code, 401)

        res_trap4 = self.client.post('/admin-panel-submit', data={'username': 'admin', 'password': '123'})
        self.assertEqual(res_trap4.status_code, 401)

    def test_03_detection_engine_and_mitre_mapping(self):
        """Test detection rules for SQLi, XSS, Cmd Injection, Path Traversal, Scanners and MITRE ATT&CK mapping."""
        # 1. SQL Injection
        self.client.get("/search?query=SELECT+*+FROM+users")
        # 2. XSS Attack
        self.client.get("/profile?name=<script>alert(document.cookie)</script>")
        # 3. Path Traversal
        self.client.get("/file?path=../../etc/passwd")
        # 4. Command Injection
        self.client.get("/system?cmd=1%20%26%26%20cat%20/etc/passwd")
        # 5. Scanner
        self.client.get("/test", headers={"User-Agent": "sqlmap/1.6#stable"})

        with app.app_context():
            logs = LogEntry.query.order_by(LogEntry.id.asc()).all()
            mitre_ids = [l.mitre_id for l in logs]

            # Verify MITRE IDs are assigned correctly instead of N/A
            self.assertIn('T1190', mitre_ids)      # SQL Injection
            self.assertIn('T1059.007', mitre_ids)  # XSS
            self.assertIn('T1083', mitre_ids)      # Path Traversal
            self.assertIn('T1059', mitre_ids)      # Command Injection
            self.assertIn('T1595', mitre_ids)      # Active Scanning

    def test_04_sha256_chain_integrity(self):
        """Test cryptographic SHA-256 block chain creation and verify-integrity API."""
        self.client.get('/')
        self.client.get('/admin-panel')
        self.client.get("/search?q=SELECT+*+FROM+db")

        res_verify = self.client.get('/api/verify-integrity')
        self.assertEqual(res_verify.status_code, 200)
        data = json.loads(res_verify.data)
        self.assertEqual(data['status'], 'VALID')
        self.assertGreater(data['verified_count'], 0)

    def test_05_rate_limiting(self):
        """Test rate limiting blocks requests after threshold."""
        rate_limit_tracker.clear()
        for i in range(5):
            res = self.client.post('/admin-panel-submit', data={'username': 'test', 'password': 'pwd'})
            self.assertEqual(res.status_code, 401)

        # 6th request should hit rate limit 429
        res_blocked = self.client.post('/admin-panel-submit', data={'username': 'test', 'password': 'pwd'})
        self.assertEqual(res_blocked.status_code, 429)

    def test_06_admin_auth_and_exports(self):
        """Test admin authentication, CSV export, PDF export, and JSON logs API."""
        rate_limit_tracker.clear()
        # Unauthenticated export attempt should redirect or fail
        res_unauth_csv = self.client.get('/api/export-csv')
        self.assertEqual(res_unauth_csv.status_code, 302)

        # Authenticate
        token = self._login_csrf_token()
        res_login = self.client.post('/real-admin-login', data={
            'password': TEST_ADMIN_PASSWORD,
            'csrf_token': token
        })
        self.assertEqual(res_login.status_code, 302)

        # Access authenticated admin panel
        res_admin = self.client.get('/real-admin-panel')
        self.assertEqual(res_admin.status_code, 200)
        self.assertIn(b'Administration Control Center', res_admin.data)
        self.assertIn(b'2026 HoneyTrap IDS', res_admin.data)

        # Test CSV export
        res_csv = self.client.get('/api/export-csv')
        self.assertEqual(res_csv.status_code, 200)
        self.assertEqual(res_csv.mimetype, 'text/csv')

        # Test PDF export
        res_pdf = self.client.get('/api/export-pdf')
        self.assertEqual(res_pdf.status_code, 200)
        self.assertEqual(res_pdf.mimetype, 'application/pdf')

        # Test JSON API
        res_json = self.client.get('/api/logs')
        self.assertEqual(res_json.status_code, 200)

        # Logout
        admin_page = self.client.get('/real-admin-panel')
        csrf = re.search(rb'<meta name="csrf-token" content="([^"]+)"', admin_page.data).group(1).decode('ascii')
        res_logout = self.client.post('/logout', data={'csrf_token': csrf})
        self.assertEqual(res_logout.status_code, 302)

    def test_07_sensitive_data_masking(self):
        """Test that sensitive parameters (password, token, secret, cookie, etc.) are masked as ******** everywhere."""
        rate_limit_tracker.clear()
        # Submit fake login with explicit password and token payload
        self.client.post('/admin-panel-submit', data={
            'username': 'attacker',
            'password': 'prefix"SECRET-SUFFIX',
            'X-API-Key': 'api-secret-xyz-789',
            'X-Auth-Token': 'header-token-xyz-789'
        }, headers={
            'X-API-Key': 'header-api-secret-123',
            'X-Auth-Token': 'header-auth-secret-456',
            'User-Agent': 'test-client auth-token=user-agent-secret-789'
        })

        with app.app_context():
            logs = LogEntry.query.order_by(LogEntry.id.desc()).all()
            self.assertGreater(len(logs), 0)
            serialized_logs = json.dumps([entry.to_dict() for entry in logs])
            for secret in (
                'SECRET-SUFFIX', 'api-secret-xyz-789', 'header-api-secret-123',
                'header-token-xyz-789', 'header-auth-secret-456', 'user-agent-secret-789'
            ):
                self.assertNotIn(secret, serialized_logs)
            self.assertIn('********', serialized_logs)

    def test_08_threat_counter_accuracy(self):
        """Test that threat alert counter accurately counts genuine security threats without double counting or LOW events."""
        rate_limit_tracker.clear()
        with app.app_context():
            db.session.query(LogEntry).delete()
            db.session.commit()

        # 1. Honeypot access (HIGH threat) -> +1
        self.client.get('/admin-panel')
        
        # 2. Failed admin authentication (MEDIUM genuine threat) -> +1
        token = self._login_csrf_token()
        self.client.post('/real-admin-login', data={
            'password': 'wrongpassword123',
            'csrf_token': token
        })

        # 3. Standard landing page request (LOW asset) -> Should NOT increment
        self.client.get('/')

        with app.app_context():
            logs = [l.to_dict() for l in LogEntry.query.all()]
            threat_count = count_threat_alerts(logs)

            # Exactly 2 genuine threats (1 HIGH honeypot trap + 1 MEDIUM failed login)
            self.assertEqual(threat_count, 2)
            self.assertEqual(len(logs), 2)  # Total threat records is 2

    def test_09_classification_and_threat_counts(self):
        """Test SQLi path detection, BROWSER_ASSET classification, 404 LOW non-threat, and synchronized stats."""
        rate_limit_tracker.clear()
        with app.app_context():
            db.session.query(LogEntry).delete()
            db.session.commit()

        # 1. SQL Injection inside URL path: /"OR1!="1
        self.client.get('/"OR1!="1')

        # 2. Browser static asset: /favicon.ico
        self.client.get('/favicon.ico')

        # 3. Normal random 404: /unknown-random-page-123
        self.client.get('/unknown-random-page-123')

        with app.app_context():
            logs = LogEntry.query.order_by(LogEntry.id.asc()).all()
            self.assertEqual(len(logs), 3)

            # Check 1: SQL Injection path
            sqli_entry = logs[0]
            self.assertIn('SQL_INJECTION', sqli_entry.event_type)
            self.assertEqual(sqli_entry.severity, 'CRITICAL')
            self.assertEqual(sqli_entry.mitre_id, 'T1190')

            # Check 2: Favicon asset
            fav_entry = logs[1]
            self.assertEqual(fav_entry.event_type, 'BROWSER_ASSET')
            self.assertEqual(fav_entry.severity, 'LOW')
            self.assertEqual(fav_entry.mitre_id, 'N/A')

            # Check 3: Normal 404
            not_found_entry = logs[2]
            self.assertEqual(not_found_entry.event_type, 'NOT_FOUND')
            self.assertEqual(not_found_entry.severity, 'LOW')
            self.assertEqual(not_found_entry.mitre_id, 'N/A')

            # Threat count check: ONLY SQL Injection is a threat (1 total threat)
            logs_dicts = [l.to_dict() for l in logs]
            threat_count = count_threat_alerts(logs_dicts)
            self.assertEqual(threat_count, 1)

            # Verify identical counts from API stats and Admin data
            admin_data = get_admin_data()
            self.assertEqual(admin_data['total_alerts'], 1)

            res_api = self.client.get('/api/stats')
            api_stats = json.loads(res_api.data)
            self.assertEqual(api_stats['total_alerts'], 1)

    def test_11_secrets_session_and_security_headers(self):
        """Require configured secrets and emit hardened session and response headers."""
        self.assertTrue(len(app.secret_key) >= 32)
        self.assertNotEqual(ADMIN_PASSWORD_HASH, TEST_ADMIN_PASSWORD)
        with self.assertRaises(RuntimeError):
            validate_security_config(None, ADMIN_PASSWORD_HASH)
        with self.assertRaises(RuntimeError):
            validate_security_config(app.secret_key, None)
        with self.assertRaises(RuntimeError):
            validate_security_config('x' * 40, 'not-a-werkzeug-hash')

        response = self.client.get('/real-admin-login')
        cookie = response.headers.get('Set-Cookie', '')
        self.assertIn('HttpOnly', cookie)
        self.assertIn('Secure', cookie)
        self.assertIn('SameSite=Lax', cookie)
        self.assertIn('Content-Security-Policy', response.headers)
        self.assertIn("script-src 'self'", response.headers['Content-Security-Policy'])
        self.assertNotIn("script-src 'self' 'unsafe-inline'", response.headers['Content-Security-Policy'])
        self.assertEqual(response.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(response.headers.get('X-Frame-Options'), 'DENY')
        self.assertIn('Permissions-Policy', response.headers)

    def test_12_csrf_and_admin_route_authorization(self):
        """Protect administrator mutations with CSRF and all admin exports/APIs with authentication."""
        self.assertEqual(self.client.get('/real-admin-panel').status_code, 302)
        self.assertEqual(self.client.get('/api/export-csv').status_code, 302)
        self.assertEqual(self.client.get('/api/export-pdf').status_code, 302)
        self.assertEqual(self.client.get('/api/logs').status_code, 401)
        self.assertEqual(self.client.post('/api/clear-logs').status_code, 302)

        self.assertEqual(
            self.client.post('/real-admin-login', data={'password': TEST_ADMIN_PASSWORD}).status_code,
            400
        )
        token = self._login_csrf_token()
        default_password_login = self.client.post('/real-admin-login', data={
            'password': 'admin123',
            'csrf_token': token
        })
        self.assertEqual(default_password_login.status_code, 200)
        login = self.client.post('/real-admin-login', data={
            'password': TEST_ADMIN_PASSWORD,
            'csrf_token': token
        })
        self.assertEqual(login.status_code, 302)
        self.assertEqual(self.client.post('/api/clear-logs').status_code, 400)

        admin_page = self.client.get('/real-admin-panel')
        match = re.search(rb'<meta name="csrf-token" content="([^"]+)"', admin_page.data)
        self.assertIsNotNone(match, 'Admin page must expose its CSRF token to its own client code')
        self.assertEqual(
            self.client.post('/api/clear-logs', headers={
                'X-CSRF-Token': match.group(1).decode('ascii')
            }).status_code,
            200
        )
        self.assertEqual(self.client.get('/logout').status_code, 400)
        self.assertEqual(
            self.client.get('/logout', query_string={
                'csrf_token': match.group(1).decode('ascii')
            }).status_code,
            302
        )

    def test_13_sensitive_sse_fields_and_safe_frontend_rendering(self):
        """Do not publish request headers to public SSE or interpolate untrusted events as HTML."""
        subscriber = queue.Queue(maxsize=2)
        sse_subscribers.append(subscriber)
        try:
            broadcast_sse_event({
                'event_type': 'TRAP_ACCESS',
                'description': '<img src=x onerror=alert(1)>',
                'headers': '{"X-API-Key":"private-header-secret"}',
                'user_agent': 'private-agent',
                'payload': '{"password":"********"}'
            })
            event = json.loads(subscriber.get_nowait()[6:].strip())
            self.assertNotIn('headers', event)
            self.assertNotIn('user_agent', event)
            self.assertEqual(event['description'], '<img src=x onerror=alert(1)>')
        finally:
            sse_subscribers.remove(subscriber)

        stream_result = {}
        stream_errors = []

        def open_stream():
            try:
                stream_result['response'] = self.app.test_client().get(
                    '/api/stream-alerts',
                    buffered=False
                )
            except Exception as exc:
                stream_errors.append(exc)

        stream_thread = threading.Thread(target=open_stream, daemon=True)
        stream_thread.start()
        deadline = time.monotonic() + 2
        while not sse_subscribers and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(sse_subscribers, 'SSE client should register its event queue')
        broadcast_sse_event({'event_type': 'TEST_EVENT'})
        stream_thread.join(timeout=2)
        self.assertFalse(stream_thread.is_alive(), 'SSE response should start after an event arrives')
        self.assertFalse(stream_errors)
        stream_response = stream_result['response']
        self.assertEqual(stream_response.status_code, 200)
        stream_response.close()

        with open(os.path.join(os.path.dirname(__file__), 'static', 'script.js'), encoding='utf-8') as script_file:
            script = script_file.read()
        self.assertNotRegex(script, r'\.innerHTML\s*=')

    def test_14_proxy_trust_request_limits_and_honeypot_safety(self):
        """Ignore forged forwarding headers, enforce request size limits, and keep trap routes inert."""
        original_networks = app.config['TRUSTED_PROXY_NETWORKS']
        try:
            app.config['TRUSTED_PROXY_NETWORKS'] = ()
            with app.test_request_context(
                '/',
                environ_base={'REMOTE_ADDR': '203.0.113.8'},
                headers={'X-Forwarded-For': '198.51.100.40'}
            ):
                self.assertEqual(get_client_ip(), '203.0.113.8')

            import ipaddress
            app.config['TRUSTED_PROXY_NETWORKS'] = (ipaddress.ip_network('10.0.0.0/8'),)
            with app.test_request_context(
                '/',
                environ_base={'REMOTE_ADDR': '10.1.1.2'},
                headers={'X-Forwarded-For': '198.51.100.40, 10.2.3.4'}
            ):
                self.assertEqual(get_client_ip(), '198.51.100.40')
        finally:
            app.config['TRUSTED_PROXY_NETWORKS'] = original_networks

        original_limit = app.config['MAX_CONTENT_LENGTH']
        try:
            app.config['MAX_CONTENT_LENGTH'] = 128
            oversized = self.client.post(
                '/admin-panel-submit',
                data='x' * 256,
                content_type='application/x-www-form-urlencoded'
            )
            self.assertEqual(oversized.status_code, 413)
        finally:
            app.config['MAX_CONTENT_LENGTH'] = original_limit

        trap_response = self.client.post('/admin-panel-submit', data={
            'username': 'tester',
            'password': 'not-a-real-password',
            'command': 'should-not-be-executed'
        })
        self.assertEqual(trap_response.status_code, 401)
        fake_file = self.client.get('/backup/passwords.txt')
        self.assertEqual(fake_file.status_code, 200)
        self.assertIn(b'admin:password123', fake_file.data)

    def test_10_false_positive_prevention_and_duplicates(self):
        """Test internal routes generate 0 false alerts, SQLi /products?id=' OR 1=1 is detected, and duplicates are suppressed."""
        rate_limit_tracker.clear()
        duplicate_log_tracker.clear()
        with app.app_context():
            db.session.query(LogEntry).delete()
            db.session.commit()

        # 1. Internal application & API requests (should NOT generate security alerts)
        self.client.get('/dashboard')
        self.client.get('/api/stats')
        self.client.get('/api/verify-integrity')
        self.client.get('/api/export-pdf')

        with app.app_context():
            logs = [l.to_dict() for l in LogEntry.query.all()]
            threats = count_threat_alerts(logs)
            self.assertEqual(threats, 0)

        # 2. Actual SQL Injection attack: /products?id=' OR 1=1
        self.client.get("/products?id=' OR 1=1")

        with app.app_context():
            logs = LogEntry.query.order_by(LogEntry.id.desc()).all()
            self.assertGreater(len(logs), 0)
            sqli_attack = logs[0]
            self.assertIn('SQL_INJECTION', sqli_attack.event_type)
            self.assertEqual(sqli_attack.severity, 'CRITICAL')
            self.assertEqual(sqli_attack.mitre_id, 'T1190')

        # 3. Duplicate attack within 5 seconds (should be suppressed)
        with app.app_context():
            count_before = len(LogEntry.query.all())
        self.client.get("/products?id=' OR 1=1")
        with app.app_context():
            count_after = len(LogEntry.query.all())
        self.assertEqual(count_before, count_after)

if __name__ == '__main__':
    unittest.main()
