# Quick Start Guide

## 🚀 Fast Setup (5 minutes)

### 1. Install MySQL
- Download and install MySQL from https://dev.mysql.com/downloads/
- Start MySQL service

### 2. Create Database
```bash
mysql -u root -p
```
Then run:
```sql
CREATE DATABASE nids_db;
SOURCE db/schema.sql;
```

Or from command line:
```bash
mysql -u root -p < db/schema.sql
```

### 3. Activate Virtual Environment
```bash
# Windows
nds_env\Scripts\activate

# Linux/Mac
source nds_env/bin/activate
```

### 4. Install Dependencies
```bash
pip install -r requirements.txt
```

### 5. Run Application
```bash
python app.py
```

### 6. Access Dashboard
- Open browser: http://localhost:5000
- Admin login: http://localhost:5000/admin/login
  - Username: `admin`
  - Password: `admin123`

## 📝 Configuration

### Database Connection
Edit `app.py` or set environment variables:
```python
db = Database(
    host='localhost',
    user='root',
    password='your_password',
    database='nids_db',
    port=3306
)
```

### Email Setup (Optional)
1. Go to Admin Panel → Settings
2. Configure Gmail SMTP:
   - Use Gmail App Password (not regular password)
   - Enable "Less secure app access" or use App Password
   - SMTP Host: `smtp.gmail.com`
   - Port: `587`

## 🎯 Testing

### Simulation Mode (Default)
- Place PCAP file in `pcaps/synflood.pcap`
- App auto-starts in simulation mode
- View dashboard for real-time updates

### Live Mode
1. Admin Panel → Overview
2. Click "Start Monitoring"
3. Select "live" mode
4. Enter network interface (e.g., "Wi-Fi", "eth0")

## ⚠️ Troubleshooting

**Database Error?**
- Check MySQL is running
- Verify credentials
- Run `python setup.py` to verify setup

**Import Error?**
- Activate virtual environment
- Run `pip install -r requirements.txt`

**No Data on Dashboard?**
- Check monitoring is started
- Verify PCAP file exists (simulation mode)
- Check network interface (live mode)

## 📚 Next Steps

1. Review `README.md` for detailed documentation
2. Configure email alerts in Admin Panel
3. Adjust detection thresholds in Settings
4. Export alerts as CSV for analysis

---

**Need Help?** Check `README.md` for detailed information.

