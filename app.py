"""
Network Intrusion Detection System (NIDS) - Final Integrated Version
"""

from flask import Flask, request, jsonify, session, redirect, url_for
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
from capture.gateway_sniffer import ACTIVE_FLOWS_DETAIL, INCIDENT_TIMELINE
from models.db import Database
from utils.email_service import EmailService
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
traffic_monitor = TrafficMonitor(db) 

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
    # Auto-stop any running monitor before starting a new one
    if monitor_thread and monitor_thread.is_alive():
        print("⚠️ Monitor already running. Force-stopping before restart...")
        safe_stop_monitor()

    traffic_monitor.monitoring = True
    # Start stats collector in background
    stats_thread = threading.Thread(target=traffic_monitor._collect_stats, daemon=True)
    stats_thread.start()
    
    if db.pool:
        db.set_setting('detection_mode', mode)
        if mode == 'simulation': db.set_setting('pcap_file', pcap_file)
        if mode == 'live': db.set_setting('interface', interface)

    # Start Sniffer in background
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
    # Wait for the thread to actually terminate
    if monitor_thread and monitor_thread.is_alive():
        monitor_thread.join(timeout=5)
    monitor_thread = None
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

@app.route('/api/admin/login', methods=['POST'])
def admin_login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    if db.verify_admin_password(username, password):
        session['admin_logged_in'] = True
        try: db.update_admin_login(username)
        except: pass
        return jsonify({'success': True, 'message': 'Logged in'})
    return jsonify({'success': False, 'error': 'Invalid credentials'}), 401

@app.route('/api/admin/logout')
def admin_logout():
    session.clear()
    return jsonify({'success': True, 'message': 'Logged out'})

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
            
            # FIX: Prevent Path Traversal by forcing basename constraint
            pcap_filename = os.path.basename(pcap_file)
            safe_pcap_path = os.path.join('pcaps', pcap_filename)
            
            # Auto-fix path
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
    try:
        latest = db.get_latest_traffic_stats()
        if not latest:
            latest = {'network_status': 'NORMAL', 'active_flows': 0, 'threat_probability': 0.0}

        # Safe JSON Parsing for Charts
        dist_json = latest.get('protocol_distribution', '{}')
        full_stats = {}
        try:
            full_stats = json.loads(dist_json) if isinstance(dist_json, str) else dist_json
        except:
            full_stats = {}

        # Extract components with fallbacks
        protocols = full_stats.get('protocols', full_stats) if 'protocols' in full_stats else full_stats
        top_sources = full_stats.get('top_sources', {})
        target_ports = full_stats.get('target_ports', {})
        packet_sizes = full_stats.get('packet_sizes', {'small': 0, 'medium': 0, 'large': 0})
        
        from capture.gateway_sniffer import THREAT_THR, DDOS_THR, ENGINE_STATE
            
        return jsonify({
            'success': True,
            'data': {
                'network_status': latest.get('network_status', 'NORMAL'),
                'active_flows': latest.get('active_flows', 0),
                'threat_score': float(latest.get('threat_probability', 0.0)),
                'ddos_risk': float(latest.get('ddos_probability', 0.0)),
                'data_source': ENGINE_STATE.get('data_source', 'LIVE'), # NEW: Mode UI Support
                'protocol_distribution': protocols,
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
@login_required
def api_dashboard_traffic():
    try:
        minutes = int(request.args.get('minutes', 60))
        stats = db.get_traffic_stats(minutes=minutes)
        data = {'timestamps': [], 'packets': [], 'bytes': [], 'threat_probability': []}
        
        last_pkts = None
        last_bytes = None
        
        for row in stats:
            ts = row['timestamp']
            data['timestamps'].append(ts.strftime('%H:%M:%S') if hasattr(ts, 'strftime') else str(ts))
            
            # Calculate raw PPS and BPS over the window instead of cumulative
            cur_pkts = int(row['total_packets'] or 0)
            cur_bytes = int(row['total_bytes'] or 0)
            
            if last_pkts is None:
                # First point in window, default 0 to avoid massive initialization spikes
                data['packets'].append(0)
                data['bytes'].append(0)
            else:
                # Append delta. Max 0 guards against sniffer restart resets
                data['packets'].append(max(0, cur_pkts - last_pkts))
                data['bytes'].append(max(0, cur_bytes - last_bytes))
                
            last_pkts = cur_pkts
            last_bytes = cur_bytes
            
            data['threat_probability'].append(float(row['threat_probability'] or 0.0))
            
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
        flows_list.reverse()  # newest first
        return jsonify({'success': True, 'data': flows_list})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/mitigation')
def api_dashboard_mitigation():
    """NEW: Returns IP reputation scores and simulated mitigation status."""
    try:
        from capture.gateway_sniffer import ip_reputation, mitigation_status
        
        # Convert defaultdict to regular dict for JSON
        reputation_data = {}
        for ip, data in ip_reputation.items():
            reputation_data[ip] = {
                "score": data["score"],
                "level": data["level"],
                "alerts": data["alerts"]
            }
        
        # Only show IPs with mitigation applied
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
                # Synchronize Email Service if toggle changed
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

@app.route('/api/admin/monitor/status')
@login_required
def api_monitor_status():
    try:
        # Determine current state
        mode = db.get_setting('detection_mode', 'simulation')
        pcap_file = db.get_setting('pcap_file', '')
        interface = db.get_setting('interface', 'Wi-Fi')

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
                'pcap_file': pcap_file,
                'interface': interface,
                'current_state': current_state
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

if __name__ == '__main__':
    # Browser auto-open removed for API mode
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=True)