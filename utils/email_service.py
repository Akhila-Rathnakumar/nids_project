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
        self.enabled = os.getenv("ENABLE_EMAIL_ALERTS", "True").lower() == "true"
        self.cooldown = int(os.getenv("EMAIL_COOLDOWN_SEC", 300))
        self.last_sent_time = 0

    def _get_recipients(self, recipient_email=None):
        """Resolve recipient(s) for an alert.
        
        Priority:
        1. Explicitly provided recipient_email (e.g. logged-in user's email)
        2. All active admin emails fetched from DB (for background sniffer alerts)
        3. SENDER_EMAIL as last resort (self-notification)
        """
        if recipient_email:
            return [recipient_email]
        
        # Try to pull all admin emails from DB
        if self.db:
            try:
                admins = self.db.fetch_all(
                    "SELECT email FROM admins WHERE is_active=1 AND email IS NOT NULL AND email != ''"
                )
                emails = [a['email'] for a in admins if a.get('email')]
                if emails:
                    return emails
            except Exception as e:
                print(f"⚠️ Could not fetch admin emails from DB: {e}")
        
        # Fallback: self-notification
        if self.sender_email:
            return [self.sender_email]
        return []

    def send_alert(self, event_type, risk_level, source_ip, message, recipient_email=None):
        """Sends an automated email alert with cooldown protection.
        
        Args:
            recipient_email: Optional specific email address.
                             If not provided, sends to all active admins in DB.
        """
        if not self.enabled:
            return

        now = time.time()
        if now - self.last_sent_time < self.cooldown:
            print(f"📧 Email suppressed (Cooldown active). Time left: {int(self.cooldown - (now - self.last_sent_time))}s")
            return

        recipients = self._get_recipients(recipient_email)
        if not recipients:
            print("❌ No recipient email available — skipping alert email.")
            return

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
        
        --
        This alert was sent by your NIDS AI system.
        Login to your dashboard to investigate and take action.
        """

        try:
            server = smtplib.SMTP(self.smtp_server, self.smtp_port)
            server.starttls()
            server.login(self.sender_email, self.sender_password)

            sent_to = []
            for to_email in recipients:
                try:
                    msg = MIMEMultipart()
                    msg['From'] = self.sender_email
                    msg['To'] = to_email
                    msg['Subject'] = subject
                    msg.attach(MIMEText(body, 'plain'))
                    server.send_message(msg)
                    sent_to.append(to_email)
                except Exception as e:
                    print(f"❌ Failed to send to {to_email}: {e}")

            server.quit()
            self.last_sent_time = now
            print(f"📧 Email alert sent to: {', '.join(sent_to)}")
            return True
        except Exception as e:
            print(f"❌ Failed to send email alert: {e}")
            return False

# Global Instance for the Sniffer
# Note: db is None here — it will look up admin emails if db is set later,
# or fall back to SENDER_EMAIL for self-notification.
email_alerts = EmailService()
