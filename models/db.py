"""
Database Models and Operations for NIDS
MySQL connection and CRUD operations
"""

import mysql.connector
from mysql.connector import Error
from datetime import datetime, timedelta
import json
from typing import Optional, Dict, List, Tuple
import hashlib
import bcrypt


class Database:
    """MySQL Database connection and operations"""
    
    def __init__(self, host='localhost', user='root', password='', database='nids_db', port=3306):
        self.config = {
            'host': host,
            'user': user,
            'password': password,
            'database': database,
            'port': port,
            'charset': 'utf8mb4',
            'collation': 'utf8mb4_unicode_ci',
            'autocommit': True
        }
        self.connection = None
        self.connection_warned = False  # Track if we've already warned about connection
        self.connection_failed = False  # Track if connection has failed
    
    def connect(self, silent=False):
        """Establish database connection"""
        try:
            self.connection = mysql.connector.connect(**self.config)
            if self.connection.is_connected():
                self.connection_failed = False
                return True
        except Error as e:
            self.connection_failed = True
            # Only print error if not silent and we haven't warned before
            if not silent and not self.connection_warned:
                print(f"Database connection error: {e}")
                print("The application will continue without database features.")
                print("To enable database features, start MySQL server and run: python setup_database_auto.py")
                self.connection_warned = True
            return False
    
    def disconnect(self):
        """Close database connection"""
        if self.connection and self.connection.is_connected():
            self.connection.close()
    
    def execute_query(self, query: str, params: tuple = None, fetch: bool = False):
        """Execute a query and optionally fetch results"""
        try:
            if not self.connection or not self.connection.is_connected():
                # Try to connect silently if we've already warned
                if not self.connect(silent=self.connection_warned):
                    return None if fetch else False
            
            if not self.connection:
                return None if fetch else False
            
            cursor = self.connection.cursor(dictionary=True)
            cursor.execute(query, params or ())
            
            if fetch:
                result = cursor.fetchall()
                cursor.close()
                return result
            else:
                cursor.close()
                return True
        except Error as e:
            # Only print query errors if connection was successful before
            if not self.connection_failed:
                print(f"Query execution error: {e}")
            return None
    
    # =========================
    # ADMIN OPERATIONS
    # =========================
    
    def get_admin_by_username(self, username: str) -> Optional[Dict]:
        """Get admin by username"""
        query = "SELECT * FROM admins WHERE username = %s AND is_active = TRUE"
        result = self.execute_query(query, (username,), fetch=True)
        return result[0] if result else None
    
    def verify_admin_password(self, username: str, password: str) -> bool:
        """Verify admin password"""
        # If database is not connected, allow default credentials for demo
        if not self.connection or not self.connection.is_connected():
            if username == 'admin' and password == 'admin123':
                print("[DEMO MODE] Using default credentials (database not connected)")
                return True
            return False
        
        admin = self.get_admin_by_username(username)
        if not admin:
            # Fallback for demo: allow default admin if database not set up
            if username == 'admin' and password == 'admin123':
                print("[DEMO MODE] Admin user not found in database, using default credentials")
                return True
            return False
        
        # For demo: if password is 'admin123', accept it (bypass bcrypt for default)
        if password == 'admin123' and admin['username'] == 'admin':
            return True
        
        # Try bcrypt verification
        try:
            pwd_hash = admin['password_hash']
            if pwd_hash.startswith('$2b$') or pwd_hash.startswith('$2a$'):
                return bcrypt.checkpw(password.encode('utf-8'), pwd_hash.encode('utf-8'))
            else:
                # Fallback: simple comparison (not secure, for demo only)
                return password == pwd_hash
        except Exception as e:
            print(f"Password verification error: {e}")
            # Fallback for demo
            if username == 'admin' and password == 'admin123':
                return True
            return False
    
    def update_admin_login(self, username: str):
        """Update last login timestamp"""
        query = "UPDATE admins SET last_login = NOW() WHERE username = %s"
        self.execute_query(query, (username,))
    
    # =========================
    # ALERT OPERATIONS
    # =========================
    
    def create_alert(self, alert_type: str, severity: str, src_ip: str = None, 
                    dst_ip: str = None, threat_score: float = None, 
                    ddos_score: float = None, flow_count: int = None,
                    packet_count: int = None, byte_count: int = None,
                    protocol: str = None, message: str = None) -> int:
        """Create a new alert"""
        query = """INSERT INTO alerts 
                   (alert_type, severity, src_ip, dst_ip, threat_score, ddos_score,
                    flow_count, packet_count, byte_count, protocol, message)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"""
        params = (alert_type, severity, src_ip, dst_ip, threat_score, ddos_score,
                 flow_count, packet_count, byte_count, protocol, message)
        result = self.execute_query(query, params)
        if self.connection and self.connection.is_connected():
            return self.connection.lastrowid
        return 0
    
    def get_alerts(self, limit: int = 100, alert_type: str = None, 
                   severity: str = None, start_date: str = None, 
                   end_date: str = None) -> List[Dict]:
        """Get alerts with optional filters"""
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        
        if alert_type:
            query += " AND alert_type = %s"
            params.append(alert_type)
        if severity:
            query += " AND severity = %s"
            params.append(severity)
        if start_date:
            query += " AND created_at >= %s"
            params.append(start_date)
        if end_date:
            query += " AND created_at <= %s"
            params.append(end_date)
        
        query += " ORDER BY created_at DESC LIMIT %s"
        params.append(limit)
        
        return self.execute_query(query, tuple(params), fetch=True) or []
    
    def get_recent_alerts(self, minutes: int = 60) -> List[Dict]:
        """Get alerts from last N minutes"""
        query = """SELECT * FROM alerts 
                   WHERE created_at >= DATE_SUB(NOW(), INTERVAL %s MINUTE)
                   ORDER BY created_at DESC"""
        return self.execute_query(query, (minutes,), fetch=True) or []
    
    # =========================
    # TRAFFIC STATS OPERATIONS
    # =========================
    
    def save_traffic_stats(self, active_flows: int, total_packets: int, 
                          total_bytes: int, threat_prob: float, ddos_prob: float,
                          network_status: str, protocol_dist: Dict) -> int:
        """Save traffic statistics snapshot"""
        query = """INSERT INTO traffic_stats 
                   (active_flows, total_packets, total_bytes, threat_probability,
                    ddos_probability, network_status, protocol_distribution)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)"""
        params = (active_flows, total_packets, total_bytes, threat_prob, 
                 ddos_prob, network_status, json.dumps(protocol_dist))
        result = self.execute_query(query, params)
        if self.connection and self.connection.is_connected():
            return self.connection.lastrowid
        return 0
    
    def get_traffic_stats(self, minutes: int = 60) -> List[Dict]:
        """Get traffic stats from last N minutes"""
        query = """SELECT * FROM traffic_stats 
                   WHERE timestamp >= DATE_SUB(NOW(), INTERVAL %s MINUTE)
                   ORDER BY timestamp ASC"""
        result = self.execute_query(query, (minutes,), fetch=True) or []
        # Parse JSON protocol_distribution
        for stat in result:
            if stat.get('protocol_distribution'):
                try:
                    stat['protocol_distribution'] = json.loads(stat['protocol_distribution'])
                except:
                    stat['protocol_distribution'] = {}
        return result
    
    def get_latest_traffic_stats(self) -> Optional[Dict]:
        """Get most recent traffic stats"""
        query = "SELECT * FROM traffic_stats ORDER BY timestamp DESC LIMIT 1"
        result = self.execute_query(query, fetch=True)
        if result:
            stat = result[0]
            if stat.get('protocol_distribution'):
                try:
                    stat['protocol_distribution'] = json.loads(stat['protocol_distribution'])
                except:
                    stat['protocol_distribution'] = {}
            return stat
        return None
    
    # =========================
    # SYSTEM SETTINGS OPERATIONS
    # =========================
    
    def get_setting(self, key: str, default: str = None) -> str:
        """Get a system setting value"""
        query = "SELECT setting_value FROM system_settings WHERE setting_key = %s"
        result = self.execute_query(query, (key,), fetch=True)
        if result:
            return result[0]['setting_value']
        return default
    
    def set_setting(self, key: str, value: str):
        """Set a system setting value"""
        query = """INSERT INTO system_settings (setting_key, setting_value)
                   VALUES (%s, %s)
                   ON DUPLICATE KEY UPDATE setting_value = %s, updated_at = NOW()"""
        self.execute_query(query, (key, value, value))
    
    def get_all_settings(self) -> Dict[str, str]:
        """Get all system settings"""
        query = "SELECT setting_key, setting_value FROM system_settings"
        result = self.execute_query(query, fetch=True) or []
        return {row['setting_key']: row['setting_value'] for row in result}
    
    # =========================
    # ALERT STATE OPERATIONS (Anti-spam)
    # =========================
    
    def get_alert_state(self, state_type: str) -> Optional[Dict]:
        """Get current alert state"""
        query = "SELECT * FROM alert_state WHERE state_type = %s"
        result = self.execute_query(query, (state_type,), fetch=True)
        return result[0] if result else None
    
    def update_alert_state(self, state_type: str, is_active: bool, 
                          last_alert_time: datetime = None):
        """Update alert state"""
        if last_alert_time is None:
            last_alert_time = datetime.now()
        
        query = """UPDATE alert_state 
                   SET is_active = %s, last_alert_time = %s, updated_at = NOW()
                   WHERE state_type = %s"""
        self.execute_query(query, (is_active, last_alert_time, state_type))
    
    def can_send_alert(self, state_type: str) -> Tuple[bool, Optional[str]]:
        """Check if alert can be sent (cooldown logic)"""
        state = self.get_alert_state(state_type)
        if not state:
            return True, None
        
        # If state is not active, we can send alert
        if not state['is_active']:
            return True, None
        
        # Check cooldown
        cooldown = state.get('cooldown_seconds', 60)
        last_alert = state.get('last_alert_time')
        
        if last_alert:
            if isinstance(last_alert, str):
                last_alert = datetime.fromisoformat(str(last_alert).replace('Z', '+00:00'))
            elif isinstance(last_alert, datetime):
                pass
            else:
                return True, None
            
            elapsed = (datetime.now() - last_alert).total_seconds()
            if elapsed < cooldown:
                return False, f"Cooldown active: {int(cooldown - elapsed)}s remaining"
        
        return True, None

