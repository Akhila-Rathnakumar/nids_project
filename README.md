# Network Intrusion Detection System (NIDS)

A complete AI-based Network Intrusion Detection System web application built with Flask, MySQL, and scikit-learn ML models.

## 🎯 Features

- **Real-Time Dashboard**: Live network monitoring with auto-refresh
- **Two-Stage ML Detection**: Threat detection → DDoS prediction
- **Email Alerts**: State-based alerts (no spam) via SMTP
- **Admin Panel**: Complete alert management and system configuration
- **Dual Mode**: Live capture or PCAP simulation
- **Severity Classification**: LOW / MEDIUM / HIGH based on threat scores
- **CSV Export**: Export alerts for analysis
- **Attack Replay**: View historical attack timelines

## 📋 Prerequisites

- Python 3.8+
- MySQL 5.7+ or MariaDB 10.3+
- Network interface (for live mode) or PCAP files (for simulation)

## 🚀 Installation

### 1. Clone/Setup Project

```bash
cd NDS2
```

### 2. Create Virtual Environment

```bash
python -m venv nds_env
```

### 3. Activate Virtual Environment

**Windows:**
```bash
nds_env\Scripts\activate
```

**Linux/Mac:**
```bash
source nds_env/bin/activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
pip install python-dotenv

```

### 5. Setup MySQL Database

1. Start MySQL server
2. Create database and user:
```sql
CREATE DATABASE nids_db;
CREATE USER 'nids_user'@'localhost' IDENTIFIED BY 'your_password';
GRANT ALL PRIVILEGES ON nids_db.* TO 'nids_user'@'localhost';
FLUSH PRIVILEGES;
```

3. Run schema:
```bash
mysql -u root -p < db/schema.sql
```

Or import manually:
```bash
mysql -u nids_user -p nids_db < db/schema.sql
```

### 6. Configure Environment Variables (Optional)

Create a `.env` file or set environment variables:

```bash
DB_HOST=localhost
DB_USER=root
DB_PASSWORD=your_password
DB_NAME=nids_db
DB_PORT=3306
SECRET_KEY=your-secret-key-here
```

## 🏃 Running the Application

## Setup databse:
STEP 1️⃣ Run the SOURCE command (this executes schema.sql)
eg:SOURCE C:/Users/ADMIN/Desktop/New folder/threat_ddos_full/NDS2/db/schema.sql;

STEP 2️⃣ Watch output

You should see messages like:

Query OK, 0 rows affected
Query OK, 1 row affected


🔍 STEP 3️⃣ VERIFY TABLES (MANDATORY)

Still inside MySQL:

USE nids_db;
SHOW TABLES;

✅ EXPECTED OUTPUT
admins
alerts
traffic_stats
system_settings
alert_state

🔁 STEP 4️⃣ Exit MySQL & Restart Flask
exit;


Then in PowerShell:

python app.py
### Start the Flask Server

```bash
python app.py
```

The application will:
- Connect to MySQL database
- Auto-start in simulation mode (if PCAP file exists)
- Start Flask server on `http://localhost:5000`

### Access Points

- **Dashboard**: http://localhost:5000/
- **Admin Login**: http://localhost:5000/admin/login
  - Default credentials: `admin` / `admin123`

## 📖 Usage Guide

### Dashboard

- **Real-Time Monitoring**: Auto-refreshes every 3 seconds
- **Status Cards**: Network status, active flows, threat score, DDoS risk
- **Charts**: Traffic timeline, threat probability, protocol distribution, attack events
- **Event Log**: Live scrolling log of detection events

### Admin Panel

1. **Overview**: System status and quick statistics
2. **Alerts**: View, filter, and export alerts
3. **Settings**: Configure detection thresholds, email settings, monitoring mode

### Starting Monitoring

**From Admin Panel:**
1. Go to Admin Panel → Overview
2. Click "Start Monitoring"
3. Choose mode: `simulation` or `live`
4. For simulation: Provide PCAP file path
5. For live: Provide network interface name

**From Code:**
The app auto-starts based on `detection_mode` setting in database.

### Email Configuration

1. Go to Admin Panel → Settings
2. Configure SMTP settings:
   - **Gmail**: Use App Password (not regular password)
   - **SMTP Host**: `smtp.gmail.com`
   - **SMTP Port**: `587`
   - **Username**: Your Gmail address
   - **Password**: Gmail App Password
3. Set admin email for alerts
4. Enable/disable email alerts

## 🔧 Configuration

### Detection Thresholds

- **Threat Threshold**: Default 0.7 (70% probability)
- **DDoS Threshold**: Default 0.5 (50% probability)
- Adjust in Admin Panel → Settings

### Alert Cooldown

- Prevents email spam
- Default: 60 seconds
- Configure in Admin Panel → Settings

### Detection Modes

- **Simulation**: Replays PCAP files (emails disabled by default)
- **Live**: Captures real network traffic (emails enabled)

## 📊 Database Schema

- **admins**: Admin user accounts
- **alerts**: Detection alerts with severity
- **traffic_stats**: Time-series traffic statistics
- **system_settings**: Configuration key-value pairs
- **alert_state**: State tracking (prevents alert spam)

## 🧪 Testing

### Simulation Mode

Place PCAP files in `pcaps/` directory:
```bash
python app.py
```

The system will auto-start with `pcaps/synflood.pcap` if available.

### Live Mode

1. Set detection mode to `live` in Admin Panel
2. Restart application
3. Or start manually from Admin Panel

**Note**: Live mode requires appropriate network permissions (admin/root on Linux).

## 🐛 Troubleshooting

### Database Connection Error

- Verify MySQL is running
- Check credentials in environment variables or code
- Ensure database exists: `mysql -u root -p -e "SHOW DATABASES;"`

### Import Errors

- Ensure virtual environment is activated
- Reinstall dependencies: `pip install -r requirements.txt`

### Permission Denied (Live Mode)

**Windows**: Run as Administrator
**Linux/Mac**: Use `sudo` or configure capabilities

### Email Not Sending

- Verify SMTP credentials
- Check Gmail App Password (not regular password)
- Check firewall/network settings
- Review email_enabled setting

## 📁 Project Structure

```
NDS2/
├── app.py                 # Main Flask application
├── requirements.txt       # Python dependencies
├── README.md             # This file
├── db/
│   └── schema.sql        # MySQL database schema
├── models/
│   ├── db.py             # Database operations
│   └── *.pkl             # ML models (ThreatDeployModel, DDoSDeployModel, Scalers)
├── templates/
│   ├── base.html         # Base template
│   ├── dashboard.html    # Main dashboard
│   ├── admin_login.html  # Admin login page
│   ├── admin_panel.html  # Admin overview
│   ├── admin_alerts.html # Alerts management
│   └── admin_settings.html # Settings page
├── static/
│   ├── css/
│   │   └── style.css     # Main stylesheet
│   └── js/
│       ├── dashboard.js  # Dashboard JavaScript
│       ├── admin_panel.js
│       ├── admin_alerts.js
│       └── admin_settings.js
├── utils/
│   ├── email_service.py      # Email alert service
│   ├── detection_service.py  # Two-stage ML detection
│   └── traffic_monitor.py    # Traffic monitoring
├── capture/
│   └── gateway_sniffer.py    # Packet capture (existing)
├── flow_engine/
│   ├── flow_builder.py      # Flow construction (existing)
│   └── aggregator.py        # Flow aggregation (existing)
└── inference/
    ├── threat_inference.py   # Threat detection (existing)
    └── ddos_inference.py    # DDoS prediction (existing)
```

## 🔒 Security Notes

- **Change default admin password** in production
- Use strong `SECRET_KEY` for Flask sessions
- Secure MySQL credentials
- Use HTTPS in production
- Restrict admin panel access

## 📝 License

This project is for educational/demonstration purposes.

## 👥 Support

For issues or questions, check:
1. Database connection and schema
2. ML model files exist in `models/` directory
3. Virtual environment is activated
4. All dependencies installed

---

**Built with ❤️ for Network Security**

