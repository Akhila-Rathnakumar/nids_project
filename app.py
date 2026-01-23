"""
Network Intrusion Detection System (NIDS) - Final Integrated Version
"""

from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from functools import wraps
import json
from datetime import datetime
import os
import time
import threading
from dotenv import load_dotenv
from flask_cors import CORS

# --- IMPORTS ---
from capture.gateway_sniffer import start_sniffing, replay_pcap, stop_sniffing as signal_stop_sniffing
from models.db import Database
from utils.email_service import EmailService
from utils.detection_service import DetectionService
from utils.traffic_monitor import TrafficMonitor

load_dotenv()

# =========================
# CONFIGURATION
# =========================
app = Flask(__name__)
val = os.environ.get('SECRET_KEY', 'nids-secret-key-2026')
app.secret_key = val
CORS(app) # Enable CORS for all routes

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
detection_service = DetectionService(db, email_service)
traffic_monitor = TrafficMonitor(db, detection_service) 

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
        print("⚠️ Monitor already running.")
        return False

    traffic_monitor.monitoring = True
    # Start stats collector in background
    stats_thread = threading.Thread(target=traffic_monitor._collect_stats, daemon=True)
    stats_thread.start()
    
    if db.pool:
        db.set_setting('detection_mode', mode)

    # Start Sniffer in background
    monitor_thread = threading.Thread(
        target=run_sniffer_thread, 
        args=(mode, interface, pcap_file),
        daemon=True
    )
    monitor_thread.start()
    return True

def safe_stop_monitor():
    if hasattr(signal_stop_sniffing, 'set'):
        signal_stop_sniffing.set()
    traffic_monitor.monitoring = False
    return True

# =========================
# ROUTES
# =========================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'admin_logged_in' not in session:
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/')
def landing():
    return render_template('landing.html')

@app.route('/dashboard')
def dashboard():
    # Use the new independent dashboard template
    return render_template('dashboard_standalone.html')

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if db.verify_admin_password(username, password):
            session['admin_logged_in'] = True
            try: db.update_admin_login(username)
            except: pass
            return redirect(url_for('admin_panel'))
        return render_template('admin_login.html', error='Invalid credentials')
    return render_template('admin_login.html')

@app.route('/admin/logout')
def admin_logout():
    session.clear()
    return redirect(url_for('admin_login'))

@app.route('/admin')
@login_required
def admin_panel():
    return render_template('admin_panel.html')

@app.route('/admin/alerts')
@login_required
def admin_alerts():
    return render_template('admin_alerts.html')

@app.route('/admin/settings')
@login_required
def admin_settings_view():
    settings = db.get_all_settings()
    return render_template('admin_settings.html', settings=settings)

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

        # Validate File Path
        if mode == 'simulation':
            if not pcap_file: return jsonify({'success': False, 'error': 'No file specified'}), 400
            # Auto-fix path
            if not os.path.exists(pcap_file):
                if os.path.exists(os.path.join('pcaps', pcap_file)):
                    pcap_file = os.path.join('pcaps', pcap_file)
                else:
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
    try:
        latest = db.get_latest_traffic_stats()
        if not latest:
            latest = {'network_status': 'NORMAL', 'active_flows': 0, 'threat_probability': 0.0}

        # Safe JSON Parsing for Charts
        dist = latest.get('protocol_distribution', '{}')
        if isinstance(dist, str):
            try: dist = json.loads(dist)
            except: dist = {}
            
        return jsonify({
            'success': True,
            'data': {
                'network_status': latest.get('network_status', 'NORMAL'),
                'active_flows': latest.get('active_flows', 0),
                'threat_score': float(latest.get('threat_probability', 0.0)),
                'ddos_risk': float(latest.get('ddos_probability', 0.0)),
                'protocol_distribution': dist
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/traffic')
def api_dashboard_traffic():
    try:
        stats = db.get_traffic_stats(minutes=60)
        
        # Convert DB rows to Simple Arrays for Charts
        data = {
            'timestamps': [],
            'packets': [],
            'bytes': []
        }
        
        for row in stats:
            ts = row['timestamp']
            data['timestamps'].append(ts.strftime('%H:%M:%S') if hasattr(ts, 'strftime') else str(ts))
            data['packets'].append(int(row['total_packets'] or 0))
            data['bytes'].append(int(row['total_bytes'] or 0))
            
        return jsonify({'success': True, 'data': data})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/events')
def api_dashboard_events():
    return jsonify({'success': True, 'data': traffic_monitor.get_event_log(50)})

@app.route('/api/dashboard/alerts')
def api_dashboard_alerts():
    try:
        minutes = int(request.args.get('minutes', 60))
        alerts = db.get_recent_alerts(minutes)
        return jsonify({'success': True, 'data': alerts})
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
            return jsonify({'success': True, 'message': 'Settings saved'})
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500
    else:
        try:
            settings = db.get_all_settings()
            return jsonify({'success': True, 'data': settings})
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/alerts')
@login_required
def api_admin_alerts_list():
    try:
        limit = int(request.args.get('limit', 100))
        # Support basic filters if needed involved in get_alerts or new method
        # For now using get_alerts with limit
        alerts = db.get_alerts(limit)
        return jsonify({'success': True, 'data': alerts, 'count': len(alerts)})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/monitor/status')
@login_required
def api_monitor_status():
    try:
        # Determine current state
        mode = db.get_setting('detection_mode', 'simulation')
        monitoring = traffic_monitor.monitoring
        # Get active thread status for safety
        if monitor_thread and not monitor_thread.is_alive():
             monitoring = False
             
        stats = db.get_latest_traffic_stats()
        current_state = stats.get('network_status', 'NORMAL') if stats else 'NORMAL'
        
        return jsonify({
            'success': True,
            'data': {
                'monitoring': monitoring,
                'mode': mode,
                'current_state': current_state
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

if __name__ == '__main__':
    if os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
        threading.Thread(target=lambda: (time.sleep(1.5), __import__('webbrowser').open("http://127.0.0.1:5000/")), daemon=True).start()
    app.run(host='0.0.0.0', port=5000, debug=True)