"""
Network Intrusion Detection System (NIDS) - Flask Web Application
Complete implementation with dashboard, admin panel, and real-time monitoring
"""

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file
from functools import wraps
import csv
import io
from datetime import datetime, timedelta
import os
import time

from models.db import Database
from utils.email_service import EmailService
from utils.detection_service import DetectionService
from utils.traffic_monitor import TrafficMonitor

# =========================
# FLASK APP INITIALIZATION
# =========================
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'nids-secret-key-change-in-production-2024')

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

# Connect to database first (will print warning if fails)
db.connect()

# Initialize services (they will handle database connection failures gracefully)
email_service = EmailService(db)
detection_service = DetectionService(db, email_service)
traffic_monitor = TrafficMonitor(db, detection_service)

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
# ROUTES - PUBLIC
# =========================

@app.route('/')
def index():
    """Main dashboard (public view)"""
    return render_template('dashboard.html')

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    """Admin login page"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        # Verify password (works even if database is not connected)
        if db.verify_admin_password(username, password):
            session['admin_logged_in'] = True
            session['admin_username'] = username
            # Try to update login timestamp (may fail if DB not connected)
            try:
                db.update_admin_login(username)
            except Exception:
                pass  # Ignore if database not available
            return redirect(url_for('admin_panel'))
        else:
            return render_template('admin_login.html', error='Invalid credentials. Use: admin / admin123')
    
    return render_template('admin_login.html')

@app.route('/admin/logout')
def admin_logout():
    """Admin logout"""
    session.clear()
    return redirect(url_for('admin_login'))

# =========================
# ROUTES - API ENDPOINTS
# =========================

@app.route('/api/dashboard/stats')
def api_dashboard_stats():
    """Get real-time dashboard statistics"""
    try:
        # Get latest traffic stats
        latest_stats = db.get_latest_traffic_stats()
        if not latest_stats:
            latest_stats = {
                'active_flows': 0,
                'total_packets': 0,
                'total_bytes': 0,
                'threat_probability': 0.0,
                'ddos_probability': 0.0,
                'network_status': 'NORMAL',
                'protocol_distribution': {}
            }
        
        # Get current monitor stats
        monitor_stats = traffic_monitor.get_stats()
        
        # Get current state
        current_state = detection_service.get_current_state()
        
        return jsonify({
            'success': True,
            'data': {
                'network_status': latest_stats.get('network_status', current_state),
                'active_flows': latest_stats.get('active_flows', monitor_stats.get('active_flows', 0)),
                'threat_score': latest_stats.get('threat_probability', 0.0),
                'ddos_risk': latest_stats.get('ddos_probability', 0.0),
                'total_packets': latest_stats.get('total_packets', 0),
                'total_bytes': latest_stats.get('total_bytes', 0),
                'protocol_distribution': latest_stats.get('protocol_distribution', {}),
                'monitoring': traffic_monitor.monitoring
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/traffic')
def api_dashboard_traffic():
    """Get traffic statistics over time"""
    try:
        minutes = int(request.args.get('minutes', 60))
        stats = db.get_traffic_stats(minutes) if db.connection else []
        
        if not stats or len(stats) == 0:
            # Return empty data structure if no stats available
            return jsonify({
                'success': True,
                'data': {
                    'timestamps': [],
                    'packets': [],
                    'bytes': [],
                    'threat_probability': [],
                    'ddos_probability': []
                }
            })
        
        # Format for Chart.js
        timestamps = [stat['timestamp'].strftime('%H:%M:%S') if isinstance(stat['timestamp'], datetime) else str(stat['timestamp']) for stat in stats]
        packets = [stat['total_packets'] for stat in stats]
        bytes_data = [stat['total_bytes'] for stat in stats]
        threat_probs = [float(stat['threat_probability']) for stat in stats]
        ddos_probs = [float(stat['ddos_probability']) for stat in stats]
        
        return jsonify({
            'success': True,
            'data': {
                'timestamps': timestamps,
                'packets': packets,
                'bytes': bytes_data,
                'threat_probability': threat_probs,
                'ddos_probability': ddos_probs
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/events')
def api_dashboard_events():
    """Get recent event log"""
    try:
        events = traffic_monitor.get_event_log(limit=50)
        return jsonify({
            'success': True,
            'data': events
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard/alerts')
def api_dashboard_alerts():
    """Get recent alerts for timeline"""
    try:
        minutes = int(request.args.get('minutes', 60))
        alerts = db.get_recent_alerts(minutes) if db.connection else []
        
        # Format for timeline chart
        alert_data = []
        for alert in alerts:
            alert_data.append({
                'timestamp': alert['created_at'].strftime('%H:%M:%S') if isinstance(alert['created_at'], datetime) else str(alert['created_at']),
                'type': alert['alert_type'],
                'severity': alert['severity'],
                'dst_ip': alert['dst_ip']
            })
        
        return jsonify({
            'success': True,
            'data': alert_data
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# =========================
# ROUTES - ADMIN PANEL
# =========================

@app.route('/admin')
@login_required
def admin_panel():
    """Admin panel dashboard"""
    return render_template('admin_panel.html')

@app.route('/admin/alerts')
@login_required
def admin_alerts():
    """Admin alerts management page"""
    return render_template('admin_alerts.html')

@app.route('/admin/settings')
@login_required
def admin_settings():
    """Admin settings page"""
    settings = db.get_all_settings()
    return render_template('admin_settings.html', settings=settings)

@app.route('/api/admin/alerts')
@login_required
def api_admin_alerts():
    """Get alerts with filters (admin API)"""
    try:
        alert_type = request.args.get('type')
        severity = request.args.get('severity')
        start_date = request.args.get('start_date')
        end_date = request.args.get('end_date')
        limit = int(request.args.get('limit', 100))
        
        alerts = db.get_alerts(
            limit=limit,
            alert_type=alert_type,
            severity=severity,
            start_date=start_date,
            end_date=end_date
        )
        
        return jsonify({
            'success': True,
            'data': alerts,
            'count': len(alerts)
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/alerts/export')
@login_required
def api_admin_alerts_export():
    """Export alerts as CSV"""
    try:
        alert_type = request.args.get('type')
        severity = request.args.get('severity')
        start_date = request.args.get('start_date')
        end_date = request.args.get('end_date')
        
        alerts = db.get_alerts(
            limit=10000,  # Large limit for export
            alert_type=alert_type,
            severity=severity,
            start_date=start_date,
            end_date=end_date
        )
        
        # Create CSV in memory
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=[
            'id', 'alert_type', 'severity', 'src_ip', 'dst_ip',
            'threat_score', 'ddos_score', 'flow_count', 'packet_count',
            'byte_count', 'protocol', 'message', 'created_at'
        ])
        writer.writeheader()
        for alert in alerts:
            writer.writerow(alert)
        
        # Create file response
        output.seek(0)
        filename = f"nids_alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        
        return send_file(
            io.BytesIO(output.getvalue().encode('utf-8')),
            mimetype='text/csv',
            as_attachment=True,
            download_name=filename
        )
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/settings', methods=['GET', 'POST'])
@login_required
def api_admin_settings():
    """Get or update system settings"""
    if request.method == 'POST':
        try:
            data = request.get_json()
            for key, value in data.items():
                db.set_setting(key, str(value))
            
            # Reload services if needed
            detection_service.threat_threshold = float(db.get_setting('threat_threshold', '0.7'))
            detection_service.ddos_threshold = float(db.get_setting('ddos_threshold', '0.5'))
            email_service._load_config()
            
            return jsonify({'success': True, 'message': 'Settings updated'})
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500
    else:
        settings = db.get_all_settings()
        return jsonify({'success': True, 'data': settings})

@app.route('/api/admin/monitor/start', methods=['POST'])
@login_required
def api_admin_monitor_start():
    """Start traffic monitoring"""
    try:
        data = request.get_json()
        mode = data.get('mode', 'simulation')
        interface = data.get('interface', 'Wi-Fi')
        pcap_file = data.get('pcap_file', 'pcaps/synflood.pcap')
        
        if not traffic_monitor.monitoring:
            traffic_monitor.start_monitoring(mode=mode, interface=interface, pcap_file=pcap_file)
            db.set_setting('detection_mode', mode)
            return jsonify({'success': True, 'message': f'Monitoring started in {mode} mode'})
        else:
            return jsonify({'success': False, 'error': 'Monitoring already active'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/monitor/stop', methods=['POST'])
@login_required
def api_admin_monitor_stop():
    """Stop traffic monitoring"""
    try:
        traffic_monitor.stop_monitoring()
        return jsonify({'success': True, 'message': 'Monitoring stopped'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/monitor/status')
@login_required
def api_admin_monitor_status():
    """Get monitoring status"""
    try:
        mode = db.get_setting('detection_mode', 'simulation')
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

@app.route('/api/monitor/start', methods=['POST'])
def api_monitor_start():
    """Start traffic monitoring (public endpoint)"""
    try:
        data = request.get_json() or {}
        mode = data.get('mode', 'simulation')
        interface = data.get('interface', 'Wi-Fi')
        pcap_file = data.get('pcap_file', 'pcaps/synflood.pcap')
        
        if not traffic_monitor.monitoring:
            traffic_monitor.start_monitoring(mode=mode, interface=interface, pcap_file=pcap_file)
            if db.connection:
                db.set_setting('detection_mode', mode)
            return jsonify({'success': True, 'message': f'Monitoring started in {mode} mode'})
        else:
            return jsonify({'success': False, 'error': 'Monitoring already active'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/monitor/stop', methods=['POST'])
def api_monitor_stop():
    """Stop traffic monitoring (public endpoint)"""
    try:
        traffic_monitor.stop_monitoring()
        return jsonify({'success': True, 'message': 'Monitoring stopped'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/monitor/status')
def api_monitor_status():
    """Get monitoring status (public endpoint)"""
    try:
        mode = db.get_setting('detection_mode', 'simulation') if db.connection else 'simulation'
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
# MAIN ENTRY POINT
# =========================

if __name__ == '__main__':
    import webbrowser
    import threading
    
    print("=" * 50)
    print("Network Intrusion Detection System (NIDS)")
    print("=" * 50)
    print("Starting Flask application...")
    print(f"Database: {db.config['database']}@{db.config['host']}")
    print("=" * 50)
    
    # Auto-open browser after a short delay
    def open_browser():
        time.sleep(1.5)  # Wait for server to start
        url = "http://localhost:5000"
        print(f"🌐 Opening browser: {url}")
        webbrowser.open(url)
    
    browser_thread = threading.Thread(target=open_browser)
    browser_thread.daemon = True
    browser_thread.start()
    
    # Start monitoring in simulation mode by default
    detection_mode = db.get_setting('detection_mode', 'simulation') if db.connection else 'simulation'
    if detection_mode == 'simulation':
        pcap_file = 'pcaps/synflood.pcap'
        if os.path.exists(pcap_file):
            print(f"🟣 Auto-starting simulation mode with {pcap_file}")
            traffic_monitor.start_monitoring(mode='simulation', pcap_file=pcap_file)
        else:
            print("⚠️ PCAP file not found. Start monitoring manually from dashboard.")
    elif detection_mode == 'live':
        interface = "Wi-Fi"
        print(f"🟢 Auto-starting live mode on {interface}")
        traffic_monitor.start_monitoring(mode='live', interface=interface)
    
    app.run(host='0.0.0.0', port=5000, debug=True, threaded=True)
