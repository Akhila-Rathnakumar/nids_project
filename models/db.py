# models/db.py

import mysql.connector
from mysql.connector import pooling, Error
import time
import json
from datetime import datetime

class Database:
    def __init__(self, host, user, password, database, port=3306):
        self.dbconfig = {
            "host": host,
            "user": user,
            "password": password,
            "database": database,
            "port": port,
            "autocommit": True
        }
        self.pool = None
        self.create_pool()

    def create_pool(self):
        try:
            self.pool = mysql.connector.pooling.MySQLConnectionPool(
                pool_name="nids_pool",
                pool_size=5,
                pool_reset_session=True,
                **self.dbconfig
            )
            print(f"✅ Database Pool Created: {self.dbconfig['database']}")
        except Error as e:
            print(f"❌ Error creating DB pool: {e}")

    def _get_connection(self):
        """Get a connection from the pool with retry logic"""
        conn = None
        try:
            if not self.pool:
                self.create_pool()
            conn = self.pool.get_connection()
            if not conn.is_connected():
                conn.reconnect(attempts=3, delay=1)
            return conn
        except Error as e:
            print(f"❌ Failed to get connection: {e}")
            return None

    # ===============================
    # GENERIC QUERY HELPER
    # ===============================
    def fetch_one(self, query, params=None):
        conn = self._get_connection()
        if not conn: return None
        try:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(query, params or ())
            result = cursor.fetchone()
            cursor.close()
            return result
        except Error as e:
            print(f"DB Read Error: {e}")
            return None
        finally:
            conn.close()

    def fetch_all(self, query, params=None):
        conn = self._get_connection()
        if not conn: return []
        try:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(query, params or ())
            result = cursor.fetchall()
            cursor.close()
            return result
        except Error as e:
            print(f"DB Read Error: {e}")
            return []
        finally:
            conn.close()

    def execute_query(self, query, params=None):
        conn = self._get_connection()
        if not conn: return
        try:
            cursor = conn.cursor()
            cursor.execute(query, params or ())
            conn.commit()
            cursor.close()
        except Error as e:
            print(f"DB Write Error: {e}")
        finally:
            conn.close()

    # ===============================
    # SPECIFIC METHODS
    # ===============================
    
    def verify_admin_password(self, username, password):
        row = self.fetch_one("SELECT password_hash FROM admins WHERE username=%s", (username,))
        return row and row["password_hash"] == password

    def update_admin_login(self, username):
        self.execute_query("UPDATE admins SET last_login=NOW() WHERE username=%s", (username,))

    def get_setting(self, key, default=None):
        row = self.fetch_one("SELECT setting_value FROM system_settings WHERE setting_key=%s", (key,))
        return row["setting_value"] if row else default

    def set_setting(self, key, value):
        self.execute_query("""
            INSERT INTO system_settings (setting_key, setting_value)
            VALUES (%s, %s)
            ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)
        """, (key, value))

    def get_all_settings(self):
        rows = self.fetch_all("SELECT setting_key, setting_value FROM system_settings")
        return {r["setting_key"]: r["setting_value"] for r in rows}

    def insert_alert(self, alert_type, severity, message, src_ip=None, dst_ip=None, 
                     threat_score=None, ddos_score=None, flow_count=None, 
                     packet_count=None, byte_count=None, protocol=None):
        self.execute_query("""
            INSERT INTO alerts (
                alert_type, severity, src_ip, dst_ip,
                threat_score, ddos_score,
                flow_count, packet_count, byte_count,
                protocol, message
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        """, (alert_type, severity, src_ip, dst_ip, threat_score, ddos_score,
              flow_count, packet_count, byte_count, protocol, message))

    def get_recent_alerts(self, minutes=60):
        return self.fetch_all("""
            SELECT * FROM alerts
            WHERE created_at >= NOW() - INTERVAL %s MINUTE
            ORDER BY created_at DESC
        """, (minutes,))

    def get_alerts(self, limit=100, alert_type=None, severity=None, start_date=None, end_date=None):
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if alert_type:
            query += " AND alert_type=%s"
            params.append(alert_type)
        if severity:
            query += " AND severity=%s"
            params.append(severity)
        query += " ORDER BY created_at DESC LIMIT %s"
        params.append(limit)
        return self.fetch_all(query, tuple(params))

    def save_traffic_stats(self, active_flows, total_packets, total_bytes,
                           threat_prob, ddos_prob, network_status, protocol_dist):
        if isinstance(protocol_dist, dict):
            try:
                protocol_dist = json.dumps(protocol_dist)
            except:
                protocol_dist = "{}"
            
        self.execute_query("""
            INSERT INTO traffic_stats (
                timestamp, active_flows, total_packets, total_bytes,
                threat_probability, ddos_probability, network_status, protocol_distribution
            ) VALUES (NOW(), %s, %s, %s, %s, %s, %s, %s)
        """, (active_flows, total_packets, total_bytes, threat_prob, ddos_prob, 
              network_status, protocol_dist))

    # --- FIX IS HERE ---
    def get_latest_traffic_stats(self, minutes=60):
        # We ignore 'minutes' for the dashboard status card. 
        # We just want the single absolute latest row to show real-time state.
        return self.fetch_one("""
            SELECT * FROM traffic_stats 
            ORDER BY timestamp DESC 
            LIMIT 1
        """)

    def get_traffic_stats(self, minutes=60):
        return self.fetch_all("""
            SELECT 
                timestamp,
                SUM(total_packets) AS total_packets,
                SUM(total_bytes) AS total_bytes,
                AVG(threat_probability) AS threat_probability,
                AVG(ddos_probability) AS ddos_probability
            FROM traffic_stats
            WHERE timestamp >= NOW() - INTERVAL %s MINUTE
            GROUP BY timestamp
            ORDER BY timestamp
        """, (minutes,))