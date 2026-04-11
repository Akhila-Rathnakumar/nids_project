import json
import threading
from datetime import datetime


class SuspiciousIPTracker:
    def __init__(self, db):
        self.db = db
        self.lock = threading.Lock()
        self._ensure_tables()

    def _ensure_tables(self):
        """Create tables if they don't exist."""
        try:
            self.db.execute_query("""
                CREATE TABLE IF NOT EXISTS suspicious_ips (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    ip_address VARCHAR(50) NOT NULL,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    total_alerts INT DEFAULT 0,
                    max_threat_score FLOAT DEFAULT 0.0,
                    risk_level VARCHAR(20) DEFAULT 'LOW',
                    attack_types JSON,
                    is_blocked BOOLEAN DEFAULT FALSE,
                    notes TEXT,
                    UNIQUE KEY unique_ip (ip_address)
                )
            """)
            self.db.execute_query("""
                CREATE TABLE IF NOT EXISTS ip_alert_history (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    ip_address VARCHAR(50) NOT NULL,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    alert_type VARCHAR(100),
                    threat_score FLOAT,
                    ddos_score FLOAT,
                    dst_ip VARCHAR(50),
                    dst_port INT,
                    protocol VARCHAR(20),
                    shap_summary TEXT
                )
            """)
        except Exception as e:
            print(f"[IPTracker] Table creation error: {e}")

    def record_suspicious_flow(self, src_ip, alert_type, threat_score,
                                ddos_score, dst_ip=None, dst_port=None,
                                protocol=None, shap_summary=None):
        """
        Call this whenever a flow is classified as THREAT or DDOS.
        Updates the suspicious_ips table and inserts into ip_alert_history.
        """
        if not src_ip or src_ip in ['Unknown', '0.0.0.0']:
            return

        with self.lock:
            try:
                # Calculate risk level
                risk_level = 'LOW'
                if threat_score >= 0.72:
                    risk_level = 'CRITICAL'
                elif threat_score >= 0.55:
                    risk_level = 'HIGH'
                elif threat_score >= 0.40:
                    risk_level = 'MEDIUM'

                # Upsert into suspicious_ips
                existing = self.db.fetch_one(
                    "SELECT id, total_alerts, attack_types, max_threat_score "
                    "FROM suspicious_ips WHERE ip_address = %s",
                    (src_ip,)
                )

                if existing:
                    # Update existing record
                    attack_types = json.loads(existing.get('attack_types') or '[]')
                    is_valid_threat = alert_type and "normal" not in alert_type.lower() and "benign" not in alert_type.lower()
                    if is_valid_threat and alert_type not in attack_types:
                        attack_types.append(alert_type)
                    new_max = max(
                        float(existing.get('max_threat_score', 0)),
                        float(threat_score)
                    )
                    self.db.execute_query("""
                        UPDATE suspicious_ips
                        SET total_alerts = total_alerts + 1,
                            last_seen = NOW(),
                            max_threat_score = %s,
                            risk_level = %s,
                            attack_types = %s
                        WHERE ip_address = %s
                    """, (new_max, risk_level, json.dumps(attack_types), src_ip))
                else:
                    # Insert new record
                    is_valid_threat = alert_type and "normal" not in alert_type.lower() and "benign" not in alert_type.lower()
                    attack_types = [alert_type] if is_valid_threat else []
                    self.db.execute_query("""
                        INSERT INTO suspicious_ips
                        (ip_address, total_alerts, max_threat_score,
                         risk_level, attack_types)
                        VALUES (%s, 1, %s, %s, %s)
                    """, (src_ip, threat_score, risk_level,
                          json.dumps(attack_types)))

                # Insert into history
                self.db.execute_query("""
                    INSERT INTO ip_alert_history
                    (ip_address, alert_type, threat_score, ddos_score,
                     dst_ip, dst_port, protocol, shap_summary)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """, (src_ip, alert_type, threat_score, ddos_score,
                      dst_ip, dst_port, protocol, shap_summary))

            except Exception as e:
                print(f"[IPTracker] Record error: {e}")

    def get_all_suspicious_ips(self, limit=100, risk_level=None):
        """Get all tracked suspicious IPs with optional risk filter."""
        try:
            if risk_level:
                return self.db.fetch_all(
                    "SELECT * FROM suspicious_ips WHERE risk_level = %s "
                    "ORDER BY last_seen DESC LIMIT %s",
                    (risk_level, limit)
                )
            return self.db.fetch_all(
                "SELECT * FROM suspicious_ips "
                "ORDER BY last_seen DESC LIMIT %s",
                (limit,)
            )
        except Exception as e:
            print(f"[IPTracker] Fetch error: {e}")
            return []

    def get_ip_history(self, ip_address, limit=50):
        """Get full alert history for a specific IP."""
        try:
            ip_info = self.db.fetch_one(
                "SELECT * FROM suspicious_ips WHERE ip_address = %s",
                (ip_address,)
            )
            history = self.db.fetch_all(
                "SELECT * FROM ip_alert_history WHERE ip_address = %s "
                "ORDER BY timestamp DESC LIMIT %s",
                (ip_address, limit)
            )
            return {'ip_info': ip_info, 'history': history}
        except Exception as e:
            print(f"[IPTracker] History error: {e}")
            return {'ip_info': None, 'history': []}

    def block_ip(self, ip_address, notes=None):
        """Mark an IP as blocked (simulated)."""
        try:
            self.db.execute_query(
                "UPDATE suspicious_ips SET is_blocked = TRUE, notes = %s "
                "WHERE ip_address = %s",
                (notes, ip_address)
            )
            return True
        except Exception as e:
            print(f"[IPTracker] Block error: {e}")
            return False

    def unblock_ip(self, ip_address):
        """Remove block from IP."""
        try:
            self.db.execute_query(
                "UPDATE suspicious_ips SET is_blocked = FALSE "
                "WHERE ip_address = %s",
                (ip_address,)
            )
            return True
        except Exception as e:
            return False

    def get_summary(self):
        """Get summary stats for dashboard."""
        try:
            row = self.db.fetch_one("""
                SELECT
                    COUNT(*) as total,
                    SUM(risk_level = 'CRITICAL') as critical,
                    SUM(risk_level = 'HIGH') as high,
                    SUM(risk_level = 'MEDIUM') as medium,
                    SUM(is_blocked = TRUE) as blocked,
                    MAX(last_seen) as last_activity
                FROM suspicious_ips
            """)
            return row or {}
        except Exception as e:
            return {}
