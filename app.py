"""
Network Intrusion Detection System (NIDS) - Integrated Version
Frontend: Dashboard & Admin Panel
Backend: Gateway Sniffer & Flow Engine
"""

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file
from functools import wraps
import csv
import io
from datetime import datetime, timedelta
import os
import time
import threading
from dotenv import load_dotenv

# --- IMPORTS FROM YOUR FRIEND'S BRAIN ---
from capture.gateway_sniffer import start_sniffing, replay_pcap, stop_sniffing as signal_stop_sniffing

# --- IMPORTS FROM YOUR FRONTEND SERVICES ---
from models.db import Database
from utils.email_service import EmailService
from utils.detection_service import DetectionService
from utils.traffic_monitor import TrafficMonitor

load_dotenv()

# =========================
# CONFIGURATION
# =========================
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'nids-secret-key-change-in-production-2024')

# Global variable to track the monitoring thread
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

# NOTE: db.connect() REMOVED. The Pool handles this automatically.

email_service = EmailService(db)
detection_service = DetectionService(db, email_service)
traffic_monitor = TrafficMonitor(db, detection_service) 

# =========================
# INTEGRATION LOGIC (THE BRIDGE)
# =========================

def run_sniffer_thread(mode, interface, pcap_file):
    """
    Wrapper to run friend's logic in a background thread
    """
    print(f"🚀 Starting Engine in {mode} mode...")
    
    # Ensure the stop signal is cleared before starting
    if hasattr(signal_stop_sniffing, 'clear'):
        signal_stop_sniffing.clear()

    if mode == 'live':
        start_sniffing(interface)
    elif mode == 'pcap':
        replay_pcap(pcap_file)
    elif mode == 'simulation':
        # If you have a specific simulation file, use replay_pcap
        replay_pcap(pcap_file)

    print("🛑 Engine logic finished.")
    # Stop the stats collector when the engine finishes
    traffic_monitor.monitoring = False

def safe_start_monitor(mode, interface, pcap_file):
    """
    Starts the thread if not already running
    """
    global monitor_thread
    
    # Check if thread is already alive
    if monitor_thread and monitor_thread.is_alive():
        print("⚠️ Monitor already running.")
        return False

    # 1. ENABLE STATS COLLECTION (This was missing!)
    traffic_monitor.monitoring = True
    stats_thread = threading.Thread(target=traffic_monitor._collect_stats, daemon=True)
    stats_thread.start()
    print("📊 Stats collector started.")
    
    # Update DB setting (Using pool check)
    if db.pool:
        db.set_setting('detection_mode', mode)

    # 2. START THE BRAIN
    monitor_thread = threading.Thread(
        target=run_sniffer_thread, 
        args=(mode, interface, pcap_file),
        daemon=True
    )
    monitor_thread.start()
    return True

def safe_stop_monitor():
    """
    Stops the friend's logic
    """
    global monitor_thread
    
    # Trigger the stop event in friend's code
    if hasattr(signal_stop_sniffing, 'set'):
        signal_stop_sniffing.set()
    
    # Stop UI stats collection
    traffic_monitor.monitoring = False
    return True

# =========================
# AUTHENTICATION DECORATOR
# =========================
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'admin_logged_in' not in session:
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated_function

# =========================
# ROUTES - PUBLIC PAGES
# =========================

@app.route('/')
def landing():
    return render_template('landing.html')

@app.route('/dashboard')
def dashboard():
    stats = traffic_monitor.get_stats()
    events = traffic_monitor.get_event_log(limit=10)
    return render_template('dashboard.html', stats=stats, events=events)

# =========================
# ROUTES - ADMIN
# =========================

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if db.verify_admin_password(username, password):
            session['admin_logged_in'] = True
            session['admin_username'] = username
            try:
                db.update_admin_login(username)
            except Exception:
                pass
            return redirect(url_for('admin_panel'))
        else:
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
def admin_settings():
    settings = db.get_all_settings()
    return render_template('admin_settings.html', settings=settings)

# =========================
# ROUTES - API (CONTROLLING THE BRAIN)
# =========================

@app.route('/api/monitor/start', methods=['POST'])
@app.route('/api/admin/monitor/start', methods=['POST'])
@login_required 
def api_monitor_start():
    try:
        data = request.get_json() or {}
        mode = data.get('mode', 'live') 
        interface = data.get('interface', 'Wi-Fi')
        pcap_file = data.get('pcap_file', 'pcaps/test.pcap')
        
        if safe_start_monitor(mode, interface, pcap_file):
            return jsonify({'success': True, 'message': f'Monitoring started in {mode} mode'})
        else:
            return jsonify({'success': False, 'error': 'Monitoring already active'})

    except Exception as e:
        print(f"Error starting monitor: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/monitor/stop', methods=['POST'])
@app.route('/api/admin/monitor/stop', methods=['POST'])
@login_required
def api_monitor_stop():
    try:
        safe_stop_monitor()
        return jsonify({'success': True, 'message': 'Stopping monitoring...'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/monitor/status')
@app.route('/api/admin/monitor/status')
def api_monitor_status():
    """Get monitoring status"""
    try:
        # Check pool instead of connection
        mode = db.get_setting('detection_mode', 'simulation') if db.pool else 'simulation'
        return jsonify({
            'success': True,
            'data': {
                'monitoring': traffic_monitor.monitoring,
                'mode': mode,
                'current_state': detection_service.get_current_state()
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# =========================
# ROUTES - API (DATA FOR DASHBOARD)
# =========================

@app.route('/api/dashboard/stats')
def api_dashboard_stats():
    try:
        # Fetch stats from DB (where Friend's logic writes to)
        latest_stats = db.get_latest_traffic_stats()
        
        if not latest_stats:
            latest_stats = {
                'active_flows': 0, 'total_packets': 0, 'total_bytes': 0,
                'threat_probability': 0.0, 'ddos_probability': 0.0,
                'network_status': 'NORMAL', 'protocol_distribution': {}
            }
        
        return jsonify({
            'success': True,
            'data': {
                'network_status': latest_stats.get('network_status', 'NORMAL'),
                'active_flows': latest_stats.get('active_flows', 0),
                'threat_score': latest_stats.get('threat_probability', 0.0),
                'ddos_risk': latest_stats.get('ddos_probability', 0.0),
                'total_packets': latest_stats.get('total_packets', 0),
                'monitoring': traffic_monitor.monitoring,
                'protocol_distribution': latest_stats.get('protocol_distribution', {})
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/traffic')
def api_dashboard_traffic():
    try:
        minutes = int(request.args.get('minutes', 60))
        # Check pool instead of connection
        stats = db.get_traffic_stats(minutes) if db.pool else []
        
        timestamps = [s['timestamp'].strftime('%H:%M:%S') for s in stats]
        packets = [s['total_packets'] for s in stats]
        bytes_data = [s['total_bytes'] for s in stats] # Added bytes
        threat_probs = [float(s['threat_probability']) for s in stats]
        
        return jsonify({
            'success': True,
            'data': {
                'timestamps': timestamps,
                'packets': packets,
                'bytes': bytes_data,
                'threat_probability': threat_probs
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/events')
def api_dashboard_events():
    try:
        events = traffic_monitor.get_event_log(limit=50)
        return jsonify({'success': True, 'data': events})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# --- THE MISSING ROUTE THAT FIXED THE 404 ---
@app.route('/api/dashboard/alerts')
def api_dashboard_alerts():
    try:
        minutes = int(request.args.get('minutes', 60))
        alerts = db.get_recent_alerts(minutes) if db.pool else []
        
        # Format for timeline chart
        alert_data = []
        for alert in alerts:
            alert_data.append({
                'timestamp': alert['created_at'].strftime('%H:%M:%S') if isinstance(alert['created_at'], datetime) else str(alert['created_at']),
                'type': alert['alert_type'],
                'severity': alert['severity'],
                'dst_ip': alert['dst_ip']
            })
        
        return jsonify({'success': True, 'data': alert_data})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/alerts')
@login_required
def api_admin_alerts():
    try:
        alerts = db.get_alerts(limit=100)
        return jsonify({'success': True, 'data': alerts})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# =========================
# MAIN ENTRY POINT
# =========================

if __name__ == '__main__':
    print("=" * 50)
    print("🚀 NIDS INTEGRATED SYSTEM STARTING")
    print("=" * 50)
    
    # Clean up old flags
    if hasattr(signal_stop_sniffing, 'clear'):
        signal_stop_sniffing.clear()

    # Open browser automatically
    def open_browser():
        time.sleep(1.5)
        import webbrowser
        webbrowser.open_new_tab("http://127.0.0.1:5000/")

    if os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
        threading.Thread(target=open_browser, daemon=True).start()

    app.run(host='0.0.0.0', port=5000, debug=True)