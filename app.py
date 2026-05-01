"""
Network Intrusion Detection System (NIDS) - Final Integrated Version
"""

from flask import Flask, request, jsonify, session, redirect, url_for
from functools import wraps
import json
from datetime import datetime, timedelta
import os
import socket
import time
import threading
from urllib.parse import urlencode, urlparse
from dotenv import load_dotenv
from flask_cors import CORS
from authlib.integrations.flask_client import OAuth

# --- IMPORTS ---
from capture.gateway_sniffer import start_sniffing, replay_pcap, stop_sniffing as signal_stop_sniffing
from capture.gateway_sniffer import ACTIVE_FLOWS_DETAIL, INCIDENT_TIMELINE, ENGINE_STATE
from models.db import Database
from utils.detection_service import detection_service
from utils.email_service import EmailService
from utils.traffic_monitor import TrafficMonitor
from utils.engine_history import MAX_POINTS, start_recorder, get_history
from utils.ip_tracker import SuspiciousIPTracker

load_dotenv()

# =========================
# CONFIGURATION
# =========================
app = Flask(__name__)
val = os.environ.get('SECRET_KEY', 'nids-secret-key-2026')
app.secret_key = val
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=30)  # for remember me
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = False
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# CORS: must use explicit origins (not '*') when supports_credentials=True
CORS(app, supports_credentials=True, origins=[
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
])

oauth = OAuth(app)
google_client_id = os.environ.get('GOOGLE_CLIENT_ID', '').strip()
google_client_secret = os.environ.get('GOOGLE_CLIENT_SECRET', '').strip()
google_oauth = None

if google_client_id and google_client_secret:
    google_oauth = oauth.register(
        name='google',
        client_id=google_client_id,
        client_secret=google_client_secret,
        server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
        client_kwargs={'scope': 'openid email profile'},
    )
else:
    print("Google OAuth is not configured. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to enable it.")

monitor_thread = None

# =========================
# DATABASE & SERVICES
# =========================
db = Database(
    host=os.environ.get('DB_HOST', 'localhost'),
    user=os.environ.get('DB_USER', 'root'),
    password=os.environ.get('DB_PASSWORD', ''),
    database=os.environ.get('DB_NAME', 'nids_db'),
    port=int(os.environ.get('DB_PORT', 3306))
)

email_service = EmailService(db)
traffic_monitor = TrafficMonitor(db)
ip_tracker = SuspiciousIPTracker(db)
explainer = detection_service

# Inject db into the global email_alerts singleton used by the sniffer.
# This enables sniffer-triggered alerts to look up admin emails from the DB
# rather than using a hardcoded RECEIVER_EMAIL.
from utils.email_service import email_alerts as _global_email_alerts
_global_email_alerts.db = db

# Run DB migrations synchronously so columns exist before any requests arrive
try:
    db.run_migrations()
    print("✅ DB migrations applied (display_name, avatar_url)")
except Exception as e:
    print(f"⚠️ DB migrations skipped: {e}")

# Auto-start rolling history recorder — runs for the lifetime of the server
start_recorder(ENGINE_STATE)

# =========================
# INTEGRATION LOGIC
# =========================

def run_sniffer_thread(mode, interface, pcap_file):
    print(f"🚀 Starting Engine in {mode} mode...")
    if hasattr(signal_stop_sniffing, 'clear'):
        signal_stop_sniffing.clear()

    if mode == 'live':
        start_sniffing(interface)
    elif mode in ['pcap', 'simulation']:
        replay_pcap(pcap_file)

    print("🛑 Engine logic finished.")
    traffic_monitor.monitoring = False

def safe_start_monitor(mode, interface, pcap_file):
    global monitor_thread
    if monitor_thread and monitor_thread.is_alive():
        print("⚠️ Monitor already running. Force-stopping before restart...")

    safe_stop_monitor()
    traffic_monitor.monitoring = True
    stats_thread = threading.Thread(target=traffic_monitor._collect_stats, daemon=True)
    stats_thread.start()
    
    if db.pool:
        db.set_setting('detection_mode', mode)
        if mode == 'simulation': db.set_setting('pcap_file', pcap_file)
        if mode == 'live': db.set_setting('interface', interface)

    monitor_thread = threading.Thread(
        target=run_sniffer_thread, 
        args=(mode, interface, pcap_file),
        daemon=True
    )
    monitor_thread.start()
    return True

def safe_stop_monitor():
    global monitor_thread
    if hasattr(signal_stop_sniffing, 'set'):
        signal_stop_sniffing.set()
    traffic_monitor.monitoring = False
    if monitor_thread and monitor_thread.is_alive():
        monitor_thread.join(timeout=5)
    monitor_thread = None
    return True

# =========================
# HELPERS
# =========================

def get_current_user():
    """Return the currently logged-in user dict or None."""
    user_id = session.get('user_id')
    if not user_id:
        return None
    return db.get_admin_by_id(user_id)

def _serialize_user(user):
    """Serialize a user row to a JSON-safe dict."""
    if not user:
        return None
    last_login = user.get('last_login')
    return {
        'id': user.get('id'),
        'username': user.get('username'),
        'email': user.get('email'),
        'display_name': user.get('display_name') or user.get('username'),
        'last_login': last_login.strftime('%Y-%m-%d %H:%M:%S') if isinstance(last_login, datetime) else str(last_login) if last_login else None,
    }

def get_allowed_google_emails():
    raw_value = os.environ.get('ALLOWED_GOOGLE_EMAILS', '')
    return {
        email.strip().lower()
        for email in raw_value.split(',')
        if email.strip()
    }

def is_google_email_allowed(email):
    normalized_email = (email or '').strip().lower()
    return normalized_email in get_allowed_google_emails()

def get_frontend_base_url():
    configured = os.environ.get('FRONTEND_URL', '').strip()
    if configured:
        return configured.rstrip('/')

    stored_origin = session.get('oauth_frontend_origin', '').strip()
    if stored_origin:
        return stored_origin.rstrip('/')

    for header_name in ('Origin', 'Referer'):
        header_value = request.headers.get(header_name, '').strip()
        if not header_value:
            continue
        parsed = urlparse(header_value)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"

    return 'http://localhost:5173'

def build_frontend_url(path, params=None, base_url=None):
    query = f"?{urlencode(params)}" if params else ""
    return f"{(base_url or get_frontend_base_url()).rstrip('/')}{path}{query}"

def get_google_redirect_uri():
    configured_redirect = os.environ.get('GOOGLE_REDIRECT_URI', '').strip()
    if configured_redirect:
        return configured_redirect

    forwarded_proto = request.headers.get('X-Forwarded-Proto', '').lower()
    scheme = 'https' if request.is_secure or forwarded_proto == 'https' else 'http'
    return url_for('google_auth_callback', _external=True, _scheme=scheme)

# =========================
# DECORATORS
# =========================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'success': False, 'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function

# =========================
# ROUTES
# =========================

@app.route('/')
def api_root():
    return jsonify({
        'status': 'online', 
        'message': 'NIDS API Server is running. Access frontend at http://localhost:5173',
        'endpoints': {
            'dashboard_stats': '/api/dashboard/stats',
            'dashboard_traffic': '/api/dashboard/traffic',
            'admin_login': '/api/admin/login' 
        }
    })

# ---- AUTH ----

@app.route('/api/admin/login', methods=['POST'])
def admin_login():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')
    remember_me = data.get('remember_me', False)

    if not username or not password:
        return jsonify({'success': False, 'error': 'Username and password are required'}), 400

    if db.verify_admin_password(username, password):
        user = db.get_admin_by_username(username)
        if not user:
            return jsonify({'success': False, 'error': 'User not found'}), 401

        # Create session
        if remember_me:
            session.permanent = True  # Uses PERMANENT_SESSION_LIFETIME (30 days)
        else:
            session.permanent = False
        
        session['user_id'] = user['id']
        session['username'] = user['username']

        try:
            db.update_admin_login(username)
            # Send login notification email to the user's email
            if user.get('email') and email_service.enabled:
                _send_login_notification(user)
        except Exception as e:
            print(f"Post-login tasks failed: {e}")

        return jsonify({
            'success': True, 
            'message': 'Logged in successfully',
            'user': _serialize_user(user)
        })

    return jsonify({'success': False, 'error': 'Invalid username or password'}), 401

@app.route('/api/admin/logout', methods=['POST', 'GET'])
def admin_logout():
    session.clear()
    return jsonify({'success': True, 'message': 'Logged out successfully'})

@app.route('/api/auth/google')
def google_auth_start():
    if not google_oauth:
        return redirect(build_frontend_url('/login', {'error': 'Google OAuth is not configured'}))

    session['oauth_frontend_origin'] = get_frontend_base_url()
    return google_oauth.authorize_redirect(get_google_redirect_uri())

@app.route('/api/auth/google/callback')
def google_auth_callback():
    frontend_base_url = get_frontend_base_url()

    auth_error = request.args.get('error')
    if auth_error:
        session.pop('oauth_frontend_origin', None)
        error_message = request.args.get('error_description') or 'Google authentication was cancelled.'
        return redirect(build_frontend_url('/login', {'error': error_message}, frontend_base_url))

    if not google_oauth:
        session.pop('oauth_frontend_origin', None)
        return redirect(build_frontend_url('/login', {'error': 'Google OAuth is not configured'}, frontend_base_url))

    try:
        token = google_oauth.authorize_access_token()
        userinfo_response = google_oauth.get(
            'https://openidconnect.googleapis.com/v1/userinfo',
            token=token,
        )
        userinfo_response.raise_for_status()
        google_user = userinfo_response.json()
    except Exception as e:
        print(f"Google OAuth callback failed: {e}")
        session.pop('oauth_frontend_origin', None)
        return redirect(build_frontend_url('/login', {'error': 'Google authentication failed. Please try again.'}, frontend_base_url))

    email = (google_user.get('email') or '').strip().lower()
    display_name = (google_user.get('name') or '').strip() or email.split('@', 1)[0]
    avatar_url = google_user.get('picture')

    if not email or not google_user.get('email_verified', False):
        session.pop('oauth_frontend_origin', None)
        return redirect(build_frontend_url('/login', {'error': 'Google account email could not be verified.'}, frontend_base_url))

    if not is_google_email_allowed(email):
        session.pop('oauth_frontend_origin', None)
        return redirect(build_frontend_url('/login', {'error': 'Access denied: your email is not authorized'}, frontend_base_url))

    try:
        user = db.upsert_google_admin(email=email, display_name=display_name, avatar_url=avatar_url)
        if not user:
            raise RuntimeError('No admin record returned for Google login')

        session.permanent = False
        session['user_id'] = user['id']
        session['username'] = user['username']

        try:
            if user.get('email') and email_service.enabled:
                _send_login_notification(user)
        except Exception as e:
            print(f"Post-Google-login tasks failed: {e}")
    except Exception as e:
        print(f"Google login provisioning failed: {e}")
        session.pop('oauth_frontend_origin', None)
        return redirect(build_frontend_url('/login', {'error': 'Unable to complete Google sign-in.'}, frontend_base_url))

    session.pop('oauth_frontend_origin', None)
    return redirect(build_frontend_url('/app/dashboard', base_url=frontend_base_url))

@app.route('/api/admin/me')
def admin_me():
    """Return the currently logged-in user's info."""
    user = get_current_user()
    if not user:
        return jsonify({'success': False, 'error': 'Not authenticated'}), 401
    return jsonify({'success': True, 'user': _serialize_user(user)})

@app.route('/api/admin/session/refresh', methods=['POST'])
@login_required
def refresh_session():
    """Refresh the session to prevent timeout."""
    session.permanent = True
    session.modified = True
    user = get_current_user()
    return jsonify({
        'success': True,
        'message': 'Session refreshed',
        'user': _serialize_user(user)
    })

# ---- PROFILE ----

@app.route('/api/admin/profile', methods=['GET', 'POST'])
@login_required
def admin_profile():
    """GET: fetch profile. POST: update email/display_name."""
    if request.method == 'GET':
        user = get_current_user()
        return jsonify({'success': True, 'user': _serialize_user(user)})
    
    # POST — update profile
    data = request.get_json() or {}
    new_email = data.get('email', '').strip()
    new_display_name = data.get('display_name', '').strip()
    user_id = session.get('user_id')

    if new_email:
        # Check email is not already used by another account
        if db.email_exists(new_email, exclude_user_id=user_id):
            return jsonify({'success': False, 'error': 'This email is already in use by another account'}), 409

    try:
        db.update_admin_profile(user_id, email=new_email or None, display_name=new_display_name or None)
        user = db.get_admin_by_id(user_id)
        return jsonify({'success': True, 'message': 'Profile updated successfully', 'user': _serialize_user(user)})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/change-password', methods=['POST'])
@login_required
def admin_change_password():
    """Change the logged-in user's password."""
    data = request.get_json() or {}
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    confirm_password = data.get('confirm_password', '')
    user_id = session.get('user_id')

    if not current_password or not new_password:
        return jsonify({'success': False, 'error': 'All password fields are required'}), 400

    if new_password != confirm_password:
        return jsonify({'success': False, 'error': 'New passwords do not match'}), 400

    if len(new_password) < 6:
        return jsonify({'success': False, 'error': 'Password must be at least 6 characters'}), 400

    success = db.update_admin_password(user_id, current_password, new_password)
    if success:
        return jsonify({'success': True, 'message': 'Password changed successfully'})
    return jsonify({'success': False, 'error': 'Current password is incorrect'}), 401

# ---- EMAIL NOTIFICATION HELPER ----

def _send_login_notification(user):
    """Send a login notification email to the user (non-blocking, best effort)."""
    def _send():
        try:
            now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            email_service.send_alert(
                event_type='Login Detected',
                risk_level='INFO',
                source_ip='Dashboard',
                message=f"A login was recorded for account '{user['username']}' at {now}.\n\nIf this was not you, please change your password immediately.",
                recipient_email=user.get('email')
            )
        except Exception:
            pass
    threading.Thread(target=_send, daemon=True).start()

# =========================
# API ENDPOINTS
# =========================

@app.route('/api/monitor/start', methods=['POST'])
@login_required 
def api_monitor_start():
    try:
        data = request.get_json() or {}
        mode = data.get('mode', 'live') 
        interface = data.get('interface', 'Wi-Fi')
        pcap_file = data.get('pcap_file', '')

        if mode == 'simulation':
            if not pcap_file: return jsonify({'success': False, 'error': 'No file specified'}), 400
            
            pcap_filename = os.path.basename(pcap_file)
            safe_pcap_path = os.path.join('pcaps', pcap_filename)
            
            if not os.path.exists(pcap_file) and os.path.exists(safe_pcap_path):
                 pcap_file = safe_pcap_path
            elif not os.path.exists(pcap_file):
                return jsonify({'success': False, 'error': f"File not found: {pcap_file}"}), 400

        if safe_start_monitor(mode, interface, pcap_file):
            return jsonify({'success': True, 'message': f'Started: {os.path.basename(pcap_file)}'})
        return jsonify({'success': False, 'error': 'Already active'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/monitor/stop', methods=['POST'])
@login_required
def api_monitor_stop():
    safe_stop_monitor()
    return jsonify({'success': True, 'message': 'Stopping...'})

@app.route('/api/dashboard/stats')
def api_dashboard_stats():
    """Real-time stats from live ENGINE_STATE (in-memory). Always accurate."""
    try:
        from capture.gateway_sniffer import THREAT_THR, DDOS_THR

        proto_dist = ENGINE_STATE.get('protocol_distribution', {})
        top_sources = ENGINE_STATE.get('top_sources', {})
        target_ports = ENGINE_STATE.get('target_ports', {})
        packet_sizes = ENGINE_STATE.get('packet_sizes', {'small': 0, 'medium': 0, 'large': 0})

        network_status = ENGINE_STATE.get('current_state', 'NORMAL')
        active_flows = ENGINE_STATE.get('active_flows', 0)
        threat_score = float(ENGINE_STATE.get('threat_score', 0.0))
        ddos_risk = float(ENGINE_STATE.get('ddos_score', 0.0))
        total_packets = ENGINE_STATE.get('total_packets', 0)
        total_bytes = ENGINE_STATE.get('total_bytes', 0)

        return jsonify({
            'success': True,
            'data': {
                'network_status': network_status,
                'threat_type': ENGINE_STATE.get('threat_type'),
                'active_flows': active_flows,
                'threat_score': threat_score,
                'ddos_risk': ddos_risk,
                'total_packets': total_packets,
                'total_bytes': total_bytes,
                'data_source': ENGINE_STATE.get('data_source', 'LIVE'),
                'protocol_distribution': proto_dist,
                'top_sources': top_sources,
                'target_ports': target_ports,
                'packet_sizes': packet_sizes,
                'thresholds': {
                    'threat': THREAT_THR,
                    'ddos': DDOS_THR
                }
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/traffic')
def api_dashboard_traffic():
    """Rolling time-series from in-memory ring buffer."""
    try:
        seconds = int(request.args.get('minutes', 30)) * 60
        window = max(1, min(seconds, MAX_POINTS))
        data = get_history(window_seconds=window)
        return jsonify({'success': True, 'data': data})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/events')
def api_dashboard_events():
    events = traffic_monitor.get_event_log(50)
    return jsonify({
        'success': True, 
        'data': events,
        'timeline': {
            'start_time': INCIDENT_TIMELINE.get('start_time'),
            'escalation_time': INCIDENT_TIMELINE.get('escalation_time'),
            'recovery_time': INCIDENT_TIMELINE.get('recovery_time'),
            'incident_type': INCIDENT_TIMELINE.get('current_incident_type'),
            'history': list(INCIDENT_TIMELINE.get('history', []))
        }
    })

@app.route('/api/dashboard/alerts')
def api_dashboard_alerts():
    try:
        minutes = int(request.args.get('minutes', 60))
        alert_type = request.args.get('type')
        severity = request.args.get('severity')
        ip = request.args.get('ip')
        
        if alert_type or severity or ip:
            alerts = db.get_filtered_alerts(
                alert_type=alert_type, severity=severity, ip=ip, limit=200
            )
        else:
            alerts = db.get_recent_alerts(minutes)
        return jsonify({'success': True, 'data': alerts})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/flows')
def api_dashboard_flows():
    """Returns recent flow details for the Live Packet Inspector."""
    try:
        flows_list = list(ACTIVE_FLOWS_DETAIL)
        flows_list.reverse()
        return jsonify({'success': True, 'data': flows_list})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/mitigation')
def api_dashboard_mitigation():
    """Returns IP reputation scores and simulated mitigation status."""
    try:
        from capture.gateway_sniffer import ip_reputation, mitigation_status
        
        reputation_data = {}
        for ip, data in ip_reputation.items():
            reputation_data[ip] = {
                "score": data["score"],
                "level": data["level"],
                "alerts": data["alerts"]
            }
        
        mitigation_data = {}
        for ip, data in mitigation_status.items():
            mitigation_data[ip] = {
                "action": data["action"],
                "reason": data["reason"],
                "severity": data["severity"]
            }
        
        return jsonify({
            'success': True,
            'data': {
                'ip_reputation': reputation_data,
                'mitigation': mitigation_data,
                'summary': {
                    'total_flagged': len(reputation_data),
                    'high_risk': sum(1 for r in reputation_data.values() if r['level'] == 'HIGH'),
                    'mitigated': len(mitigation_data)
                }
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/settings', methods=['GET', 'POST'])
@login_required
def api_admin_settings():
    if request.method == 'POST':
        try:
            data = request.get_json()
            for key, value in data.items():
                db.set_setting(key, value)
                if key == 'ENABLE_EMAIL_ALERTS':
                    from utils.email_service import email_alerts
                    email_alerts.enabled = str(value).lower() == 'true'
            return jsonify({'success': True, 'message': 'Settings saved'})
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500
    else:
        try:
            settings = db.get_all_settings()
            return jsonify({'success': True, 'data': settings})
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/alerts/counts')
@login_required
def api_admin_alerts_counts():
    """Fast COUNT-based alert stats — never capped by row limit."""
    try:
        counts = db.get_alert_counts()
        return jsonify({'success': True, 'data': counts})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/alerts')
@login_required
def api_admin_alerts_list():
    try:
        limit = int(request.args.get('limit', 100))
        alert_type = request.args.get('type')
        severity = request.args.get('severity')
        ip = request.args.get('ip')
        
        if alert_type or severity or ip:
            alerts = db.get_filtered_alerts(
                alert_type=alert_type, severity=severity, ip=ip, limit=limit
            )
        else:
            alerts = db.get_alerts(limit)
        return jsonify({'success': True, 'data': alerts, 'count': len(alerts)})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/admin/alert-types')
@login_required
def api_admin_alert_types():
    """Return distinct alert_type values from the alerts table for dynamic filter dropdowns."""
    try:
        types = db.get_distinct_alert_types()
        return jsonify({'success': True, 'data': types})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/monitor/status')
@login_required
def api_monitor_status():
    try:
        mode = db.get_setting('detection_mode', 'simulation')
        pcap_file = db.get_setting('pcap_file', '')
        interface = db.get_setting('interface', 'Wi-Fi')

        monitoring = traffic_monitor.monitoring
        if monitor_thread and not monitor_thread.is_alive():
             monitoring = False
             
        stats = db.get_latest_traffic_stats()
        current_state = stats.get('network_status', 'NORMAL') if stats else 'NORMAL'
        
        return jsonify({
            'success': True,
            'data': {
                'monitoring': monitoring,
                'mode': mode,
                'pcap_file': pcap_file,
                'interface': interface,
                'current_state': current_state
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# =========================
# NEW: SUSPICIOUS IP TRACKER ROUTES
# =========================

@app.route('/api/suspicious-ips')
@login_required
def api_suspicious_ips():
    """Get all suspicious IPs."""
    try:
        risk_level = request.args.get('risk_level')
        limit = int(request.args.get('limit', 100))
        data = ip_tracker.get_all_suspicious_ips(limit=limit, risk_level=risk_level)
        summary = ip_tracker.get_summary()
        return jsonify({'success': True, 'data': data, 'summary': summary})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/suspicious-ips/<ip_address>')
@login_required
def api_ip_history(ip_address):
    """Get full history for a specific IP."""
    try:
        data = ip_tracker.get_ip_history(ip_address)
        return jsonify({'success': True, 'data': data})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/suspicious-ips/<ip_address>/block', methods=['POST'])
@login_required
def api_block_ip(ip_address):
    """Block a suspicious IP (simulated)."""
    try:
        data = request.get_json() or {}
        notes = data.get('notes', 'Manually blocked by admin')
        success = ip_tracker.block_ip(ip_address, notes)
        return jsonify({'success': success})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/suspicious-ips/<ip_address>/unblock', methods=['POST'])
@login_required
def api_unblock_ip(ip_address):
    """Unblock an IP."""
    try:
        success = ip_tracker.unblock_ip(ip_address)
        return jsonify({'success': success})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/explain', methods=['POST'])
def api_explain():
    """Explain a prediction using the loaded detection model."""
    try:
        data = request.get_json() or {}
        features = data.get('features', {})
        if not features:
            return jsonify({'success': False, 'error': 'No features provided'}), 400
        explanation = explainer.explain(features)
        return jsonify({'success': True, 'data': explanation})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

if __name__ == '__main__':
    host = os.environ.get('HOST') or os.environ.get('APP_HOST') or '127.0.0.1'
    port = int(os.environ.get('PORT', 5000))
    
    print(f"🚀 Starting Flask server on http://{host}:{port}")
    app.run(host=host, port=port, debug=True)
