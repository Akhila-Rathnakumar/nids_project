"""
Email Alert Service for NIDS
Sends email alerts on state changes (no spam)
"""

import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from typing import Optional, Dict
from models.db import Database


class EmailService:
    """Email alert service with SMTP support"""
    
    def __init__(self, db: Database):
        self.db = db
        self.smtp_config = None
        self._load_config()
    
    def _load_config(self):
        """Load email configuration from database"""
        email_enabled = self.db.get_setting('email_enabled', 'true') if self.db.connection else 'true'
        self.smtp_config = {
            'enabled': email_enabled.lower() == 'true' if email_enabled else False,
            'host': self.db.get_setting('email_smtp_host', 'smtp.gmail.com') if self.db.connection else 'smtp.gmail.com',
            'port': int(self.db.get_setting('email_smtp_port', '587') or '587') if self.db.connection else 587,
            'user': self.db.get_setting('email_smtp_user', '') if self.db.connection else '',
            'password': self.db.get_setting('email_smtp_password', '') if self.db.connection else '',
            'admin_email': self.db.get_setting('email_admin', 'admin@nids.local') if self.db.connection else 'admin@nids.local'
        }
    
    def is_enabled(self) -> bool:
        """Check if email alerts are enabled"""
        self._load_config()
        return self.smtp_config['enabled']
    
    def send_alert(self, alert_type: str, severity: str, details: Dict) -> bool:
        """
        Send email alert (only if state changed and cooldown passed)
        
        Args:
            alert_type: 'THREAT' or 'DDOS'
            severity: 'LOW', 'MEDIUM', 'HIGH'
            details: Dict with alert information
        """
        if not self.is_enabled():
            return False
        
        # Check if we can send alert (cooldown logic)
        can_send, reason = self.db.can_send_alert(alert_type)
        if not can_send:
            print(f"Email alert skipped: {reason}")
            return False
        
        # Check if this is a state change
        current_state = self.db.get_alert_state(alert_type)
        if current_state and current_state.get('is_active'):
            # Already in this state, don't send duplicate
            return False
        
        try:
            # Update state before sending
            self.db.update_alert_state(alert_type, True, datetime.now())
            
            # Send email
            success = self._send_email(alert_type, severity, details)
            
            if success:
                print(f"✅ Email alert sent: {alert_type} - {severity}")
            else:
                # Revert state if email failed
                self.db.update_alert_state(alert_type, False)
            
            return success
        except Exception as e:
            print(f"Email alert error: {e}")
            return False
    
    def _send_email(self, alert_type: str, severity: str, details: Dict) -> bool:
        """Internal method to send email via SMTP"""
        if not self.smtp_config['user'] or not self.smtp_config['password']:
            print("Email credentials not configured")
            return False
        
        try:
            # Create message
            msg = MIMEMultipart()
            msg['From'] = self.smtp_config['user']
            msg['To'] = self.smtp_config['admin_email']
            msg['Subject'] = f"🚨 NIDS Alert: {alert_type} Detected ({severity})"
            
            # Build email body
            body = self._build_email_body(alert_type, severity, details)
            msg.attach(MIMEText(body, 'plain'))
            
            # Send email
            with smtplib.SMTP(self.smtp_config['host'], self.smtp_config['port']) as server:
                server.starttls()
                server.login(self.smtp_config['user'], self.smtp_config['password'])
                server.send_message(msg)
            
            return True
        except Exception as e:
            print(f"SMTP error: {e}")
            return False
    
    def _build_email_body(self, alert_type: str, severity: str, details: Dict) -> str:
        """Build email body text"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        body = f"""
========================================
NETWORK INTRUSION DETECTION SYSTEM ALERT
========================================

Alert Type: {alert_type}
Severity: {severity}
Timestamp: {timestamp}

Details:
--------
"""
        
        if details.get('src_ip'):
            body += f"Source IP: {details['src_ip']}\n"
        if details.get('dst_ip'):
            body += f"Destination IP: {details['dst_ip']}\n"
        if details.get('threat_score'):
            body += f"Threat Score: {details['threat_score']:.3f}\n"
        if details.get('ddos_score'):
            body += f"DDoS Score: {details['ddos_score']:.3f}\n"
        if details.get('flow_count'):
            body += f"Active Flows: {details['flow_count']}\n"
        if details.get('packet_count'):
            body += f"Packet Count: {details['packet_count']}\n"
        if details.get('byte_count'):
            body += f"Byte Count: {details['byte_count']:,}\n"
        if details.get('protocol'):
            body += f"Protocol: {details['protocol']}\n"
        if details.get('message'):
            body += f"\nMessage: {details['message']}\n"
        
        body += f"""
----------------------------------------
This is an automated alert from the NIDS.
Please investigate immediately if severity is HIGH.
----------------------------------------
"""
        
        return body
    
    def send_state_clear(self, alert_type: str):
        """Send notification when threat state clears"""
        if not self.is_enabled():
            return
        
        # Update state to inactive
        self.db.update_alert_state(alert_type, False)

