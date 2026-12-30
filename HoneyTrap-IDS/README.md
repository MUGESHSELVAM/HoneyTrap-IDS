# 🍯 HoneyTrap IDS - Intrusion Detection System

A sophisticated **Intrusion Detection System (IDS)** built with Flask that uses deception techniques (honeypots) to detect, track, and log unauthorized access attempts in real-time.

## 📋 Overview

HoneyTrap IDS is an advanced security application that creates realistic fake endpoints and login pages to attract attackers. When unauthorized access or malicious activities are detected, the system logs comprehensive information including timestamps, event types, descriptions, and source IP addresses.

### Key Features:

- 🎯 **Multiple Honeypot Traps** - Realistic fake endpoints to detect attackers
- 📊 **Real-time Dashboard** - Live monitoring of security events
- 🚨 **Instant Alerts** - Automatic alert generation and logging
- 📝 **Comprehensive Logging** - JSON and text file storage
- 🔐 **Admin Control Panel** - Secure dashboard with authentication
- ⏱️ **Rate Limiting** - Automatic detection of brute force attacks
- 📥 **Export Capabilities** - CSV export for analysis
- 🔍 **Advanced Search** - Filter and search logs in real-time

## 🍯 Deception Traps

The application creates three honeypot endpoints designed to lure attackers and log their activities:

### 1. **Fake Admin Login Panel**
- **URL:** `/admin-panel`
- **Purpose:** Captures credential theft attempts
- **Detection:** Logs username/password submission attempts
- **Alert Type:** `TRAP_LOGIN_ATTEMPT`

### 2. **Fake Password File**
- **URL:** `/backup/passwords.txt`
- **Purpose:** Detects unauthorized file access
- **Content:** Fake credentials to mislead attackers
- **Alert Type:** `TRAP_ACCESS`
- **Severity:** CRITICAL

### 3. **Fake API Endpoint**
- **URL:** `/api/secure-data`
- **Purpose:** Identifies API exploitation attempts
- **Response:** 401 Unauthorized (realistic error)
- **Alert Type:** `TRAP_ACCESS`

## 🔍 Detection & Alerting System

### Event Types Logged:

| Event Type | Description | Severity |
|-----------|-------------|----------|
| **ALERT** | Security alert for suspicious activity | 🔴 CRITICAL |
| **TRAP_ACCESS** | Unauthorized access to honeypot | 🟠 HIGH |
| **TRAP_LOGIN_ATTEMPT** | Login attempt on fake admin panel | 🟠 HIGH |
| **ADMIN_LOGIN** | Admin panel authentication | 🟢 LOW |
| **ADMIN_LOGIN_FAILED** | Failed admin authentication | 🟡 MEDIUM |
| **ADMIN_ACTION** | Administrative operations | 🟢 LOW |
| **NOT_FOUND** | 404 errors and invalid requests | 🟡 MEDIUM |

### Detection Rules:

1. **Trap Access Detection**
   - Any HTTP request to honeypot endpoints triggers immediate logging
   - Alert generated with full request details

2. **Login Attempt Detection**
   - Credentials submitted to fake admin panel = `TRAP_LOGIN_ATTEMPT` event
   - Multiple login attempts trigger rate limit alert

3. **Rate Limiting**
   - **Threshold:** 5 requests per minute per IP
   - **Action:** Automatic alert on exceeding limit
   - **Purpose:** Detect brute force attacks

4. **Suspicious Pattern Detection**
   - Multiple failed login attempts
   - Rapid-fire requests to honeypots
   - Unauthorized API calls

## 📊 Logging System

### Log Storage

#### **logs.json**
- Primary log storage in JSON format
- Contains all events with full details
- Fields: `timestamp`, `event_type`, `description`, `ip`
- Updated in real-time

#### **alerts.log**
- Text-based alert log
- Timestamp + Alert description + Source IP
- Human-readable format
- Useful for quick scanning and grep operations

### Log Structure

```json
{
  "timestamp": "2024-04-16T10:30:45.123456",
  "event_type": "ALERT",
  "description": "CRITICAL: Unauthorized access attempt to backup/passwords.txt",
  "ip": "192.168.1.100"
}
```

## 🚨 Alert System

### Alert Generation

Alerts are automatically generated and stored in two locations:

1. **Console Output** - Printed to terminal with visual indicators
2. **alerts.log** - Text file for permanent record
3. **logs.json** - Structured log for analysis

### Alert Format

```
[2024-04-16T10:20:30.123456] ALERT: Login attempt with credentials (user: admin) (IP: 192.168.1.100)
```

### Alert Triggers

- Unauthorized access to honeypot endpoints
- Login credentials submitted to fake panel
- Failed authentication attempts
- Rate limit breaches
- Suspicious API requests

## 💻 Backend Architecture

### Flask Application (app.py)

#### Core Functions:

- **`log_event()`** - Records event to logs.json
- **`log_alert()`** - Creates and stores alert
- **`check_rate_limit()`** - Enforces per-IP rate limiting
- **`get_client_ip()`** - Extracts client IP address

#### Routes:

| Route | Method | Purpose |
|-------|--------|---------|
| `/` | GET | Home page with system overview |
| `/dashboard` | GET | Real-time monitoring dashboard |
| `/logs` | GET | Detailed logs viewer with filters |
| `/admin-panel` | GET | **HONEYPOT** - Fake login page |
| `/backup/passwords.txt` | GET | **HONEYPOT** - Fake password file |
| `/api/secure-data` | GET | **HONEYPOT** - Fake API endpoint |
| `/admin-panel-submit` | POST | **HONEYPOT** - Login form handler |
| `/real-admin-login` | GET/POST | Real admin authentication |
| `/real-admin-panel` | GET | Admin control panel (protected) |
| `/api/clear-logs` | POST | Clear all logs (admin only) |
| `/api/export-csv` | GET | Export logs as CSV |
| `/api/logs` | GET | Get logs as JSON |
| `/api/stats` | GET | Get system statistics |
| `/logout` | GET | Logout from admin panel |

### Authentication

- **Admin Password:** Configured as a Werkzeug password hash in `ADMIN_PASSWORD_HASH`; there is no default credential.
- **Protection Method:** Hashed password verification and session-based authentication
- **Login Route:** `/real-admin-login`

## 🎨 Frontend

### Pages

#### **Index (Home)**
- System overview and features
- Current alert count
- Links to dashboard and logs
- Security information

#### **Dashboard**
- Real-time statistics
- Recent logs (last 10 events)
- Honeypot endpoint list
- System status information
- Auto-refreshes every 30 seconds

#### **Logs Page**
- Complete event log table
- Search functionality
- Event type filtering
- IP address tracking
- Export to JSON

#### **Admin Panel**
- Password-protected access
- System statistics
- Log management tools
- CSV export functionality
- Complete log viewing

### UI Components

- **Color-coded badges** - Event type visualization
- **Alert highlighting** - Red background for alerts
- **Responsive design** - Mobile-friendly layout
- **Search & filter** - Advanced log analysis
- **Real-time updates** - Auto-refreshing dashboard

## 📦 Project Structure

```
HoneyTrap-IDS/
├── app.py                 # Flask application (main server)
├── requirements.txt       # Python dependencies
├── logs.json             # Primary log storage (JSON)
├── alerts.log            # Alert log (text)
├── README.md             # This file
│
├── templates/            # HTML templates
│   ├── index.html        # Home page
│   ├── dashboard.html    # Dashboard page
│   ├── logs.html         # Logs viewer
│   ├── login.html        # Fake admin login (honeypot)
│   └── admin.html        # Real admin panel
│
└── static/               # Static assets
    ├── style.css         # Global styles (1000+ lines)
    └── script.js         # Client-side JavaScript
```

## 🚀 Installation & Setup

### Prerequisites

- Python 3.7+
- pip (Python package manager)

### Step 1: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 2: Run the Application

```bash
python app.py
```

### Step 3: Access the Application

**Default URLs:**
- **Home:** http://localhost:5000/
- **Dashboard:** http://localhost:5000/dashboard
- **Logs:** http://localhost:5000/logs
- **Admin Panel:** http://localhost:5000/real-admin-login

### Administrator Login

- **Username Field:** Any value (not validated)
- **Password:** The administrator password used to create `ADMIN_PASSWORD_HASH`
- **Login URL:** http://localhost:5000/real-admin-login

The application refuses to start unless `SECRET_KEY` and `ADMIN_PASSWORD_HASH` are configured. Generate values before starting it:

```powershell
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:ADMIN_PASSWORD_HASH = python -c "from getpass import getpass; from werkzeug.security import generate_password_hash; print(generate_password_hash(getpass()))"
python app.py
```

Session cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` by default. For local HTTP-only development, `SESSION_COOKIE_SECURE=false` may be set explicitly; do not use that setting for network deployments.

## 📈 Usage Guide

### Monitoring Security Events

1. **View Dashboard**
   - Navigate to `/dashboard`
   - Check real-time alert count
   - Review recent suspicious activities

2. **Analyze Logs**
   - Go to `/logs`
   - Use search to find specific IPs or events
   - Filter by event type
   - Export data if needed

3. **Admin Management**
   - Access `/real-admin-login`
   - Enter the password corresponding to the configured password hash
   - View all logs
   - Export as CSV for external analysis
   - Clear logs if needed

### Testing the System

To test honeypot detection:

```bash
# Access fake admin panel (triggers alert)
curl http://localhost:5000/admin-panel

# Access fake password file (triggers critical alert)
curl http://localhost:5000/backup/passwords.txt

# Call fake API endpoint
curl http://localhost:5000/api/secure-data

# Multiple login attempts (triggers rate limit alert)
for i in {1..6}; do 
  curl -X POST http://localhost:5000/admin-panel-submit \
    -d "username=test&password=test"
done
```

## 🔒 Security Features

### Rate Limiting

- **Limit:** 5 requests per minute per IP address
- **Time Window:** 60 seconds
- **Enforcement:** Per-IP tracking in memory
- **Alert:** Generates alert when exceeded

### Admin Authentication

- Session-based authentication
- Password protection for admin panel
- Secure logout functionality
- Access logging for admin actions

### Data Protection

- Timestamps for all events
- IP address logging
- Immutable audit trail
- JSON structured data format

## 📊 Analysis & Reporting

### Export Formats

#### **CSV Export**
- Columns: Timestamp, Event Type, Description, IP Address
- Compatible with Excel/Google Sheets
- Perfect for security analysis
- Historical record keeping

#### **JSON Export**
- Full event details
- Programmatic access
- Integration with other tools
- Data structure preservation

### Statistics Available

- Total number of events
- Total security alerts
- Alert rate percentage
- System status
- Event type breakdown

## ⚙️ Configuration

### Runtime Environment

`SECRET_KEY` and `ADMIN_PASSWORD_HASH` are required. The server exits at startup if either is missing or invalid.

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///honeytrap.db` locally | SQLAlchemy URI; Vercel SQLite uses `/tmp/honeytrap-ids/honeytrap.db` |
| `SESSION_COOKIE_SECURE` | `true` | Require HTTPS for session cookies |
| `MAX_CONTENT_LENGTH` | `1048576` | Maximum request body size in bytes |
| `TRUSTED_PROXY_CIDRS` | empty | Comma-separated trusted proxy networks |
| `HOST` | `127.0.0.1` | Address used by the development server |
| `FLASK_DEBUG` | `false` | Development debugger toggle; keep disabled outside local development |

The application still sets `ALERTS_FILE`, `RATE_LIMIT_THRESHOLD`, and `RATE_LIMIT_WINDOW` as constants in `app.py`.

Create the password hash with `werkzeug.security.generate_password_hash` and store only the resulting hash in `ADMIN_PASSWORD_HASH`. Do not commit the signing key, password, or hash to source control. Configure `TRUSTED_PROXY_CIDRS` only with networks belonging to proxies under your control; forwarded client-IP headers are ignored from all other peers.

When using SQLite on Vercel, the database is written under `/tmp/honeytrap-ids` because the deployed application directory is read-only. The `alerts.log` file is also stored there. Vercel's `/tmp` storage is temporary and can be cleared between executions or deployments; SQLite data and alerts stored there are **not durable**. Use a persistent database and external log storage when durable production records are required.

## 🧪 Testing Scenarios

### Scenario 1: Unauthorized File Access

```bash
curl http://localhost:5000/backup/passwords.txt
```

**Expected:** CRITICAL alert logged for unauthorized password file access

### Scenario 2: Fake Login Attempt

```bash
curl -X POST http://localhost:5000/admin-panel-submit \
  -d "username=attacker&password=password123"
```

**Expected:** Alert logged for malicious login attempt

### Scenario 3: Brute Force Detection

```bash
for i in {1..7}; do
  curl -X POST http://localhost:5000/admin-panel-submit \
    -d "username=admin&password=wrong"
done
```

**Expected:** 
- First 5 requests logged as login attempts
- 6th+ requests trigger rate limit alert

### Scenario 4: API Exploitation

```bash
curl http://localhost:5000/api/secure-data \
  -H "Authorization: Bearer token123"
```

**Expected:** Alert for unauthorized API access

## 📝 Log Analysis Examples

### Find all alerts from a specific IP

```bash
grep "192.168.1.100" alerts.log
```

### Count total security alerts

```bash
grep "ALERT:" alerts.log | wc -l
```

### Find all login attempts

```bash
grep "TRAP_LOGIN_ATTEMPT" alerts.log
```

### Extract timestamps

```bash
grep "ALERT:" alerts.log | cut -d']' -f1
```

## 🎯 Real-World Applications

1. **Security Testing** - Test defenses against deception attacks
2. **Threat Intelligence** - Gather data on attacker behavior
3. **Incident Response** - Track security events in real-time
4. **Compliance** - Maintain audit logs for regulations
5. **Research** - Study intrusion patterns and techniques
6. **Training** - Educate on security best practices

## 🐛 Troubleshooting

### Issue: Port 5000 already in use

```bash
# Change port in app.py
app.run(port=5001)
```

### Issue: Permission denied on logs

```bash
# Fix permissions
chmod 644 logs.json alerts.log
```

### Issue: Alerts not showing

1. Check Flask is running with `debug=True`
2. Verify logs.json is writable
3. Check browser console for errors

## 📚 Dependencies

- **Flask** (2.3.3+) - Web framework
- **Werkzeug** (2.3.7+) - WSGI utility library

## 🔐 Security Notes

### Production Deployment

Before deploying to production:

1. Change default admin password
2. Use HTTPS/TLS
3. Run behind reverse proxy (nginx)
4. Implement rate limiting at reverse proxy level
5. Regular log rotation
6. Monitor disk space for logs
7. Set up automated alerting

### Data Privacy

- Store sensitive data securely
- Implement log retention policies
- Anonymize logs if needed
- Encrypt logs in transit
- Regular security audits

## 📄 License

Open source - Use freely for educational and security purposes.

## 👨‍💻 Developer Notes

### Code Structure

- **app.py:** 500+ lines of Flask routes and utilities
- **style.css:** 1000+ lines of responsive design
- **script.js:** 300+ lines of client-side functionality
- **Templates:** 5 HTML files with semantic markup

### Future Enhancements

- Database integration (SQLite/PostgreSQL)
- Email alert notifications
- API-based log retrieval
- Machine learning for pattern detection
- Distributed honeypot network
- Mobile app for alerts
- Real-time WebSocket updates

## 📧 Support

For issues, suggestions, or improvements, refer to the application logs and error messages in the browser console.

---

🍯 **HoneyTrap IDS** - *Catch the Attackers Before They Know They're Caught*

**Version:** 1.0
**Last Updated:** April 2026
**Python Version:** 3.7+
**Flask Version:** 2.3.3+
