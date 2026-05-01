import mysql.connector
from mysql.connector import pooling, Error
import time
import json
import re
import secrets
from datetime import datetime

class Database:
    def __init__(self, host, user, password, database, port=3306):
        self.dbconfig = {
            "host": host, "user": user, "password": password,
            "database": database, "port": port, "autocommit": True
        }
        self.pool = None
        self.create_pool()

    def create_pool(self):
        try:
            self.pool = mysql.connector.pooling.MySQLConnectionPool(
                pool_name="nids_pool", pool_size=5, pool_reset_session=True, **self.dbconfig
            )
            print(f"✅ Database Pool Created: {self.dbconfig['database']}")
        except Error as e:
            print(f"❌ Error creating DB pool: {e}")

    def run_migrations(self):
        """Run schema migrations. Checks column existence before adding."""
        columns_to_add = [
            ("admins", "display_name", "VARCHAR(100) NULL"),
            ("admins", "avatar_url", "VARCHAR(255) NULL"),
        ]
        db_name = self.dbconfig.get("database", "nids_db")
        for table, column, col_def in columns_to_add:
            try:
                exists = self.fetch_one(
                    "SELECT COUNT(*) as cnt FROM INFORMATION_SCHEMA.COLUMNS "
                    "WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s AND COLUMN_NAME=%s",
                    (db_name, table, column)
                )
                if exists and exists.get("cnt", 0) == 0:
                    self.execute_query(f"ALTER TABLE `{table}` ADD COLUMN `{column}` {col_def}")
            except Exception as e:
                print(f"⚠️ Migration for {table}.{column} skipped: {e}")


    def _get_connection(self):
        try:
            if not self.pool: self.create_pool()
            conn = self.pool.get_connection()
            if not conn.is_connected(): conn.reconnect(attempts=3, delay=1)
            return conn
        except Error: return None

    @staticmethod
    def _serialize_row(row):
        """Convert datetime objects in a DB row dict to ISO 8601 strings."""
        if not row:
            return row
        out = {}
        for k, v in row.items():
            out[k] = v.isoformat() if isinstance(v, datetime) else v
        return out

    def fetch_one(self, query, params=None):
        conn = self._get_connection()
        if not conn: return None
        try:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(query, params or ())
            result = cursor.fetchone()
            cursor.close()
            return self._serialize_row(result)
        except Error: return None
        finally: conn.close()

    def fetch_all(self, query, params=None):
        conn = self._get_connection()
        if not conn: return []
        try:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(query, params or ())
            result = cursor.fetchall()
            cursor.close()
            return [self._serialize_row(r) for r in result]
        except Error: return []
        finally: conn.close()

    def execute_query(self, query, params=None):
        conn = self._get_connection()
        if not conn: return None
        try:
            cursor = conn.cursor()
            cursor.execute(query, params or ())
            conn.commit()
            last_id = cursor.lastrowid
            cursor.close()
            return last_id
        except Error as e: print(f"DB Write Error: {e}")
        finally: conn.close()

    # --- ADMIN AUTH ---
    def verify_admin_password(self, username, password):
        row = self.fetch_one("SELECT password_hash FROM admins WHERE username=%s AND is_active=1", (username,))
        return row and row["password_hash"] == password

    def update_admin_login(self, username):
        self.execute_query("UPDATE admins SET last_login=NOW() WHERE username=%s", (username,))

    def get_admin_by_username(self, username):
        # Use COALESCE so it works even before display_name migration runs
        return self.fetch_one(
            "SELECT id, username, email, COALESCE(display_name, username) as display_name, last_login FROM admins WHERE username=%s AND is_active=1",
            (username,)
        )

    def get_admin_by_id(self, user_id):
        return self.fetch_one(
            "SELECT id, username, email, COALESCE(display_name, username) as display_name, last_login FROM admins WHERE id=%s AND is_active=1",
            (user_id,)
        )


    def get_admin_by_email(self, email):
        return self.fetch_one(
            "SELECT id, username, email, COALESCE(display_name, username) as display_name, last_login FROM admins WHERE email=%s AND is_active=1",
            (email,)
        )

    def _normalize_admin_username(self, value):
        normalized = re.sub(r'[^a-zA-Z0-9_]+', '_', (value or '').strip().lower())
        normalized = re.sub(r'_+', '_', normalized).strip('_')
        return (normalized or 'google_admin')[:50]

    def _build_unique_admin_username(self, value):
        base = self._normalize_admin_username(value)
        candidate = base
        suffix = 1

        while self.fetch_one("SELECT id FROM admins WHERE username=%s LIMIT 1", (candidate,)):
            suffix_token = f"_{suffix}"
            candidate = f"{base[:50 - len(suffix_token)]}{suffix_token}"
            suffix += 1

        return candidate

    def upsert_google_admin(self, email, display_name=None, avatar_url=None):
        normalized_email = (email or '').strip().lower()
        if not normalized_email:
            return None

        existing = self.fetch_one(
            "SELECT id FROM admins WHERE email=%s LIMIT 1",
            (normalized_email,)
        )

        if existing:
            self.execute_query(
                """
                UPDATE admins
                SET email=%s,
                    display_name=COALESCE(%s, display_name),
                    avatar_url=COALESCE(%s, avatar_url),
                    is_active=1,
                    last_login=NOW()
                WHERE id=%s
                """,
                (normalized_email, display_name or None, avatar_url or None, existing["id"])
            )
            return self.get_admin_by_id(existing["id"])

        username_seed = display_name or normalized_email.split('@', 1)[0]
        username = self._build_unique_admin_username(username_seed)
        user_id = self.execute_query(
            """
            INSERT INTO admins (username, email, password_hash, display_name, avatar_url, last_login, is_active)
            VALUES (%s, %s, %s, %s, %s, NOW(), 1)
            """,
            (
                username,
                normalized_email,
                secrets.token_urlsafe(32),
                display_name or username,
                avatar_url or None,
            )
        )
        return self.get_admin_by_id(user_id)

    def update_admin_profile(self, user_id, email=None, display_name=None):
        """Update a user's profile email and/or display name."""
        if email and display_name:
            self.execute_query(
                "UPDATE admins SET email=%s, display_name=%s WHERE id=%s",
                (email, display_name, user_id)
            )
        elif email:
            self.execute_query("UPDATE admins SET email=%s WHERE id=%s", (email, user_id))
        elif display_name:
            self.execute_query("UPDATE admins SET display_name=%s WHERE id=%s", (display_name, user_id))

    def update_admin_password(self, user_id, current_password, new_password):
        """Verify current password and update to new password. Returns True on success."""
        row = self.fetch_one("SELECT password_hash FROM admins WHERE id=%s", (user_id,))
        if not row or row["password_hash"] != current_password:
            return False
        self.execute_query("UPDATE admins SET password_hash=%s WHERE id=%s", (new_password, user_id))
        return True

    def email_exists(self, email, exclude_user_id=None):
        """Check if email is already taken by another user."""
        if exclude_user_id:
            row = self.fetch_one("SELECT id FROM admins WHERE email=%s AND id != %s", (email, exclude_user_id))
        else:
            row = self.fetch_one("SELECT id FROM admins WHERE email=%s", (email,))
        return row is not None

    # --- SETTINGS ---
    def get_setting(self, key, default=None):
        row = self.fetch_one("SELECT setting_value FROM system_settings WHERE setting_key=%s", (key,))
        return row["setting_value"] if row else default

    def set_setting(self, key, value):
        self.execute_query("""
            INSERT INTO system_settings (setting_key, setting_value)
            VALUES (%s, %s) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)
        """, (key, value))

    def get_all_settings(self):
        rows = self.fetch_all("SELECT setting_key, setting_value FROM system_settings")
        return {r["setting_key"]: r["setting_value"] for r in rows}

    # --- ALERTS ---
    def get_alert_counts(self):
        """Return total, critical, high, and DDoS alert counts via COUNT() — never capped by LIMIT."""
        row = self.fetch_one("""
            SELECT
                COUNT(*) AS total,
                SUM(severity = 'CRITICAL') AS critical,
                SUM(severity = 'HIGH') AS high,
                SUM(alert_type = 'DDOS' OR alert_type = 'ML_DDOS') AS ddos
            FROM alerts
        """)
        return {
            'total':    int(row['total'])    if row and row['total']    else 0,
            'critical': int(row['critical']) if row and row['critical'] else 0,
            'high':     int(row['high'])     if row and row['high']     else 0,
            'ddos':     int(row['ddos'])     if row and row['ddos']     else 0,
        }

    def insert_alert(self, alert_type, severity, message, src_ip=None, dst_ip=None, 
                     threat_score=None, ddos_score=None, protocol=None, **kwargs):
        self.execute_query("""
            INSERT INTO alerts (
                alert_type, severity, src_ip, dst_ip,
                threat_score, ddos_score, protocol, message
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
        """, (alert_type, severity, src_ip, dst_ip, threat_score, ddos_score, protocol, message))

    def get_recent_alerts(self, minutes=60):
        return self.fetch_all("SELECT * FROM alerts WHERE created_at >= NOW() - INTERVAL %s MINUTE ORDER BY created_at DESC", (minutes,))

    def get_alerts(self, limit=100):
        return self.fetch_all("SELECT * FROM alerts ORDER BY created_at DESC LIMIT %s", (limit,))

    def get_filtered_alerts(self, alert_type=None, severity=None, ip=None, limit=100):
        """Get alerts with optional filtering by type, severity, and IP."""
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if alert_type:
            query += " AND alert_type = %s"
            params.append(alert_type)
        if severity:
            query += " AND severity = %s"
            params.append(severity)
        if ip:
            query += " AND (src_ip LIKE %s OR dst_ip LIKE %s)"
            params.extend([f"%{ip}%", f"%{ip}%"])
        query += " ORDER BY created_at DESC LIMIT %s"
        params.append(limit)
        return self.fetch_all(query, tuple(params))

    def get_distinct_alert_types(self):
        """Return all unique alert_type values from the alerts table."""
        rows = self.fetch_all("SELECT DISTINCT alert_type FROM alerts WHERE alert_type IS NOT NULL ORDER BY alert_type")
        return [r["alert_type"] for r in rows if r.get("alert_type")]

    # --- TRAFFIC STATS ---
    def save_traffic_stats(self, active_flows, total_packets, total_bytes,
                           threat_prob, ddos_prob, network_status, protocol_dist,
                           top_sources=None, target_ports=None, packet_sizes=None):
        
        full_json_data = {
            "protocols": json.loads(protocol_dist) if isinstance(protocol_dist, str) else protocol_dist,
            "top_sources": top_sources or {},
            "target_ports": target_ports or {},
            "packet_sizes": packet_sizes or {}
        }
        
        json_str = json.dumps(full_json_data)

        self.execute_query("""
            INSERT INTO traffic_stats (
                timestamp, active_flows, total_packets, total_bytes,
                threat_probability, ddos_probability, network_status, protocol_distribution
            ) VALUES (NOW(), %s, %s, %s, %s, %s, %s, %s)
        """, (active_flows, total_packets, total_bytes, threat_prob, ddos_prob, 
              network_status, json_str))

    def get_latest_traffic_stats(self):
        return self.fetch_one("SELECT * FROM traffic_stats ORDER BY timestamp DESC LIMIT 1")

    # --- Optimized Traffic Stats (Downsampled for Performance) ---
    def get_traffic_stats(self, minutes=60):
        """
        Retrieves traffic stats grouped by 5-second intervals to prevent UI lag.
        """
        return self.fetch_all("""
            SELECT 
                FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(timestamp) / 5) * 5) as timestamp,
                MAX(total_packets) as total_packets, 
                MAX(total_bytes) as total_bytes, 
                MAX(threat_probability) as threat_probability
            FROM traffic_stats 
            WHERE timestamp >= NOW() - INTERVAL %s MINUTE
            GROUP BY FLOOR(UNIX_TIMESTAMP(timestamp) / 5)
            ORDER BY timestamp ASC
        """, (minutes,))
