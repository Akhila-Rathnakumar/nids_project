import smtplib
import os
import time
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

class EmailService:
    def __init__(self, db=None):
        self.db = db
        self.smtp_server = os.getenv("SMTP_SERVER")
        self.smtp_port = int(os.getenv("SMTP_PORT", 587))
        self.sender_email = os.getenv("SENDER_EMAIL")
        self.sender_password = os.getenv("SENDER_PASSWORD")
        self.receiver_email = os.getenv("RECEIVER_EMAIL")
        self.enabled = os.getenv("ENABLE_EMAIL_ALERTS", "True").lower() == "true"
        self.cooldown = int(os.getenv("EMAIL_COOLDOWN_SEC", 300))
        
        self.last_sent_time = 0

    def send_alert(self, event_type, risk_level, source_ip, message):
        """Sends an automated email alert with cooldown protection."""
        if not self.enabled:
            return

        now = time.time()
        if now - self.last_sent_time < self.cooldown:
            print(f"📧 Email suppressed (Cooldown active). Time left: {int(self.cooldown - (now - self.last_sent_time))}s")
            return

        # Prepare Content
        subject = f"🚨 NIDS ALERT: {event_type} [{risk_level}]"
        body = f"""
        ==================================================
        AI-NIDS INTRUSION ALERT
        ==================================================
        Timestamp:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        Event Type:  {event_type}
        Risk Level:  {risk_level}
        Source IP:   {source_ip or 'N/A'}
        
        Details:
        {message}
        """

        try:
            msg = MIMEMultipart()
            msg['From'] = self.sender_email
            msg['To'] = self.receiver_email
            msg['Subject'] = subject
            msg.attach(MIMEText(body, 'plain'))

            server = smtplib.SMTP(self.smtp_server, self.smtp_port)
            server.starttls()
            server.login(self.sender_email, self.sender_password)
            server.send_message(msg)
            server.quit()

            self.last_sent_time = now
            print(f"📧 Email alert sent to {self.receiver_email}")
            return True
        except Exception as e:
            print(f"❌ Failed to send email alert: {e}")
            return False

# Global Instance for the Sniffer
email_alerts = EmailService()
