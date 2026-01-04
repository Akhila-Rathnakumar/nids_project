import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import threading
import time

class EmailService:
    def __init__(self, db):
        self.db = db
        self.last_sent = {}
        self.config = {}
        self._load_config()

    def _load_config(self):
        """
        Load email settings from DB
        """
        # FIX: Check for 'pool' instead of 'connection'
        if self.db and getattr(self.db, 'pool', None):
            self.config = {
                'enabled': self.db.get_setting('email_enabled', 'true').lower() == 'true',
                'host': self.db.get_setting('email_smtp_host', 'smtp.gmail.com'),
                'port': int(self.db.get_setting('email_smtp_port', '587')),
                'user': self.db.get_setting('email_smtp_user', ''),
                'password': self.db.get_setting('email_smtp_password', ''),
                'admin_email': self.db.get_setting('email_admin', 'admin@example.com')
            }
        else:
            # Fallback defaults if DB is not ready
            self.config = {
                'enabled': False,
                'host': 'smtp.gmail.com',
                'port': 587,
                'user': '',
                'password': '',
                'admin_email': ''
            }

    def send_alert(self, subject, body):
        """
        Send email in a background thread to avoid blocking
        """
        # Reload config to get latest settings
        self._load_config()

        if not self.config.get('enabled'):
            return

        if not self.config.get('user') or not self.config.get('password'):
            print("⚠️ Email not configured, skipping alert.")
            return

        # Simple spam prevention (don't send same subject within 5 minutes)
        last_time = self.last_sent.get(subject, 0)
        if time.time() - last_time < 300:
            return

        self.last_sent[subject] = time.time()

        # Run in thread
        threading.Thread(target=self._send_async, args=(subject, body)).start()

    def _send_async(self, subject, body):
        try:
            msg = MIMEMultipart()
            msg['From'] = self.config['user']
            msg['To'] = self.config['admin_email']
            msg['Subject'] = f"[NIDS ALERT] {subject}"

            msg.attach(MIMEText(body, 'plain'))

            server = smtplib.SMTP(self.config['host'], self.config['port'])
            server.starttls()
            server.login(self.config['user'], self.config['password'])
            text = msg.as_string()
            server.sendmail(self.config['user'], self.config['admin_email'], text)
            server.quit()
            
            print(f"📧 Email alert sent to {self.config['admin_email']}")

        except Exception as e:
            print(f"❌ Failed to send email: {e}")