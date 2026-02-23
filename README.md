# 🛡️ Network Intrusion Detection System (NIDS)

A full-stack **Network Intrusion Detection System** that monitors live network traffic and/or replays PCAP files to detect threats and DDoS attacks in real-time using Machine Learning.

---

## 📋 Table of Contents

1. [Project Overview](#-project-overview)
2. [System Architecture](#-system-architecture)
3. [Prerequisites](#-prerequisites)
4. [Installation Guide](#-installation-guide)
   - [Step 1 — Clone / Download the Project](#step-1--clone--download-the-project)
   - [Step 2 — Python Backend Setup](#step-2--python-backend-setup)
   - [Step 3 — MySQL Database Setup](#step-3--mysql-database-setup)
   - [Step 4 — Configure Environment Variables](#step-4--configure-environment-variables)
   - [Step 5 — Frontend Setup](#step-5--frontend-setup)
5. [Running the Project](#-running-the-project)
6. [Default Login Credentials](#-default-login-credentials)
7. [Operating Modes](#-operating-modes)
8. [Project Structure](#-project-structure)
9. [API Endpoints Reference](#-api-endpoints-reference)
10. [Troubleshooting](#-troubleshooting)

---

## 🔍 Project Overview

| Component | Technology |
|---|---|
| **Backend** | Python 3.10+, Flask, Scapy |
| **Frontend** | React 19, Vite, Tailwind CSS, Chart.js |
| **Database** | MySQL 8.x |
| **ML Models** | scikit-learn (Random Forest / Isolation Forest) |
| **Packet Capture** | Scapy (live sniffing + PCAP replay) |

**Key Features:**
- 🔴 **Live Network Monitoring** — sniff packets on any network interface in real-time
- 📂 **PCAP Simulation Mode** — replay `.pcap` files without a live network
- 🤖 **ML-based Threat Detection** — classifies traffic as Normal / Threat / DDoS
- 📊 **Real-time Dashboard** — charts, flow inspector, IP reputation, mitigation status
- 📧 **Email Alerts** — sends notifications when threats are detected
- 👤 **Multi-User Auth** — secure session-based login with bcrypt password hashing

---

## 🏗️ System Architecture

```
┌─────────────────────────────────────────────────────┐
│                   Browser (React)                    │
│            http://localhost:5173                     │
└──────────────────────┬──────────────────────────────┘
                       │ HTTP REST API
┌──────────────────────▼──────────────────────────────┐
│              Flask Backend (app.py)                  │
│               http://localhost:5000                  │
│  ┌──────────────┐  ┌─────────────┐  ┌────────────┐  │
│  │ capture/     │  │ inference/  │  │ models/    │  │
│  │ gateway_     │  │ ML engine   │  │ db.py      │  │
│  │ sniffer.py   │  │             │  │            │  │
│  └──────────────┘  └─────────────┘  └────────────┘  │
└──────────────────────┬──────────────────────────────┘
                       │
┌──────────────────────▼──────────────────────────────┐
│              MySQL Database (nids_db)                │
│  Tables: admins, alerts, traffic_stats,             │
│          system_settings, alert_state               │
└─────────────────────────────────────────────────────┘
```

---

## ✅ Prerequisites

Before starting, make sure the following are installed on your system:

### Required Software

| Software | Minimum Version | Download |
|---|---|---|
| **Python** | 3.10+ | [python.org](https://www.python.org/downloads/) |
| **Node.js** | 18+ | [nodejs.org](https://nodejs.org/) |
| **MySQL Server** | 8.0+ | [mysql.com](https://dev.mysql.com/downloads/mysql/) |
| **Npcap** *(Windows only)* | Latest | [npcap.com](https://npcap.com/#download) |
| **Git** *(optional)* | Any | [git-scm.com](https://git-scm.com/) |

> **⚠️ Windows Users:** You **MUST** install [Npcap](https://npcap.com/#download) for live packet capture to work with Scapy. During installation, check **"Install Npcap in WinPcap API-compatible mode"**.

---

## 🚀 Installation Guide

Open a **PowerShell** or **Command Prompt** terminal and follow these steps in order.

---

### Step 1 — Clone / Download the Project

If you have Git:
```bash
git clone <your-repo-url>
cd "Threat and ddos"
```

Otherwise, extract the ZIP file and navigate into the project folder:
```bash
cd "c:\Users\ADMIN\Desktop\Project\Threat and ddos"
```

---

### Step 2 — Python Backend Setup

#### 2a. Create a Virtual Environment

```bash
python -m venv nds_venv
```

#### 2b. Activate the Virtual Environment

**Windows (PowerShell):**
```powershell
.\nds_venv\Scripts\Activate.ps1
```

**Windows (Command Prompt):**
```cmd
nds_venv\Scripts\activate.bat
```

> 💡 You should see `(nds_venv)` appear at the start of your terminal prompt, confirming the virtual environment is active.

#### 2c. Install Python Dependencies

```bash
pip install -r requirements.txt
```

This installs:
- `Flask` — web framework
- `flask-cors` — cross-origin resource sharing
- `mysql-connector-python` — MySQL database connector
- `scikit-learn`, `pandas`, `numpy`, `joblib` — ML libraries
- `scapy` — packet capture library
- `bcrypt` — password hashing
- `python-dotenv` — environment variable loading

---

### Step 3 — MySQL Database Setup

#### 3a. Make sure MySQL Server is running

Open **MySQL Workbench**, **XAMPP**, or start the service manually:
```powershell
# Start MySQL via services (run as Administrator)
net start mysql80
```

#### 3b. Create the Database and Tables

Run the automated setup script:
```bash
python setup_database.py
```

When prompted, enter your MySQL credentials:
```
Host [localhost]:       ← press Enter for default
User [root]:            ← press Enter for default (or type your user)
Password:               ← type your MySQL root password
Port [3306]:            ← press Enter for default
```

The script will:
- Create the `nids_db` database
- Create all required tables (`admins`, `alerts`, `traffic_stats`, `system_settings`, `alert_state`)
- Create a default admin account

✅ Expected output:
```
✅ Connected to MySQL server
✅ Database setup complete!
✅ admins
✅ alerts
✅ traffic_stats
✅ system_settings
✅ alert_state
✅ Admin user exists: admin
```

**Default admin credentials created:**
- Username: `admin`
- Password: `admin123`

---

### Step 4 — Configure Environment Variables

Edit the `.env` file in the project root to match your MySQL credentials:

```bash
# Open with notepad
notepad .env
```

Update these values:
```ini
# ----- Database (MySQL) -----
DB_HOST=localhost
DB_USER=root               # ← change to your MySQL username
DB_PASSWORD=your_password  # ← change to your MySQL password
DB_NAME=nids_db
DB_PORT=3306

# ----- Flask App -----
SECRET_KEY=your-secret-key-here   # ← change to any random string
PORT=5000

# SMTP Configuration (Gmail — optional, for email alerts)
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SENDER_EMAIL=your_email@gmail.com     # ← your Gmail address
SENDER_PASSWORD=your_app_password     # ← Gmail App Password (not your normal password)

# Feature Toggles
ENABLE_EMAIL_ALERTS=True
EMAIL_COOLDOWN_SEC=300
```

> **📌 Gmail App Password Setup:**
> 1. Go to your Google Account → Security
> 2. Enable **2-Step Verification**
> 3. Go to **App Passwords** → generate a new one for "Mail"
> 4. Paste that 16-character password into `SENDER_PASSWORD`
>
> If you don't need email alerts, set `ENABLE_EMAIL_ALERTS=False`.

---

### Step 5 — Frontend Setup

#### 5a. Navigate to the frontend directory

```bash
cd frontend
```

#### 5b. Install Node.js dependencies

```bash
npm install
```

This installs: React, Vite, TailwindCSS, Chart.js, Axios, React Router, and more.

#### 5c. Go back to the project root

```bash
cd ..
```

---

## ▶️ Running the Project

You need **two terminals open simultaneously** — one for the backend and one for the frontend.

---

### Terminal 1 — Start the Backend (Flask API)

Make sure the virtual environment is activated, then:

```bash
# From project root: c:\Users\ADMIN\Desktop\Project\Threat and ddos
.\nds_venv\Scripts\Activate.ps1
python app.py
```

✅ You should see:
```
✅ DB migrations applied (display_name, avatar_url)
 * Running on http://0.0.0.0:5000
 * Debug mode: on
```

The backend API is now running at: **http://localhost:5000**

---

### Terminal 2 — Start the Frontend (React Dev Server)

```bash
# From the frontend directory
cd frontend
npm run dev
```

✅ You should see:
```
  VITE v7.x.x  ready in xxx ms

  ➜  Local:   http://localhost:5173/
  ➜  Network: http://xxx.xxx.xxx.xxx:5173/
```

The frontend is now running at: **http://localhost:5173**

---

### Open the App

Open your browser and go to:

```
http://localhost:5173
```

---

## 🔑 Default Login Credentials

| Field | Value |
|---|---|
| **Username** | `admin` |
| **Password** | `admin123` |

> ⚠️ Change your password immediately after first login via the Profile page.

---

## 🖥️ Operating Modes

The NIDS supports three detection modes, configurable from the **Admin Dashboard**:

### 1. 🔴 Live Mode
Captures packets from an actual network interface in real-time.
- **Requires:** Npcap installed (Windows), admin/root privileges
- **How to use:** Select `Live` mode in the Admin panel, choose your network interface (e.g., `Wi-Fi`, `Ethernet`), and click **Start Monitoring**

### 2. 📂 Simulation / PCAP Mode
Replays packets from a saved `.pcap` file — no live network required.
- **Good for:** Testing, demos, and offline development
- **How to use:** Place your `.pcap` file inside the `pcaps/` folder, select `Simulation` mode, enter the filename, and click **Start Monitoring**
- **Included test file:** `test_attack.pcap` (in root directory)

### 3. 🤖 Automatic (Default)
Starts in simulation mode using the default PCAP if no interface is specified.

> **Generating Test PCAP Files:**
> ```bash
> # Generate a demo PCAP with mixed normal and attack traffic
> python generate_long_demo.py
>
> # Generate a basic test PCAP
> python generate_test_pcap.py
> ```
> Output files will be saved in the `pcaps/` directory.

---

## 📁 Project Structure

```
Threat and ddos/
│
├── app.py                    # 🏠 Main Flask application & all API routes
├── requirements.txt          # 📦 Python dependencies
├── .env                      # ⚙️  Environment configuration (DB, SMTP, keys)
├── setup_database.py         # 🗄️  Interactive DB setup script
├── setup_database_auto.py    # 🗄️  Automated DB setup (no prompts)
│
├── capture/
│   └── gateway_sniffer.py   # 🔍 Packet capture engine (live + PCAP replay)
│
├── inference/
│   └── ...                   # 🤖 ML inference pipeline
│
├── models/
│   ├── db.py                 # 🗄️  Database connection & query layer
│   ├── threat_model.pkl      # 🧠 Trained threat detection ML model
│   ├── ddos_model.pkl        # 🧠 Trained DDoS detection ML model
│   ├── scaler.pkl            # 📐 Feature scaler
│   └── feature_order.pkl     # 📋 Feature column order for inference
│
├── utils/
│   ├── email_service.py      # 📧 Email alert service
│   ├── traffic_monitor.py    # 📊 Traffic statistics collector
│   └── engine_history.py     # 📈 Rolling time-series history recorder
│
├── db/
│   └── schema.sql            # 🗄️  SQL schema (tables + seed data)
│
├── pcaps/                    # 📂 Place your .pcap files here
├── test_attack.pcap          # 🧪 Sample PCAP with attack traffic
│
├── frontend/                 # ⚛️  React + Vite frontend
│   ├── src/                  # React source files
│   ├── package.json          # Node.js dependencies
│   ├── vite.config.js        # Vite configuration
│   └── tailwind.config.js    # Tailwind CSS configuration
│
└── model_traing_code/        # 📓 Jupyter notebooks for model training
```

---

## 🔗 API Endpoints Reference

The backend exposes these REST API endpoints at `http://localhost:5000`:

### Authentication
| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/admin/login` | Login with username & password |
| `POST` | `/api/admin/logout` | Logout and clear session |
| `GET` | `/api/admin/me` | Get current logged-in user |

### Monitoring Control
| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/monitor/start` | Start the detection engine |
| `POST` | `/api/monitor/stop` | Stop the detection engine |
| `GET` | `/api/admin/monitor/status` | Check engine status |

### Dashboard Data
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/dashboard/stats` | Real-time stats (threat score, flows, status) |
| `GET` | `/api/dashboard/traffic` | Rolling time-series traffic data |
| `GET` | `/api/dashboard/events` | Security event log + incident timeline |
| `GET` | `/api/dashboard/alerts` | Recent alerts (filterable by type/severity/IP) |
| `GET` | `/api/dashboard/flows` | Live packet inspector flows |
| `GET` | `/api/dashboard/mitigation` | IP reputation & mitigation status |

### Admin Settings
| Method | Endpoint | Description |
|---|---|---|
| `GET/POST` | `/api/admin/settings` | Get/update system settings |
| `GET/POST` | `/api/admin/profile` | Get/update admin profile |
| `POST` | `/api/admin/change-password` | Change account password |

---

## 🛠️ Troubleshooting

### ❌ "ModuleNotFoundError" on `python app.py`
**Cause:** Virtual environment not activated or dependencies not installed.
```bash
# Activate virtual environment
.\nds_venv\Scripts\Activate.ps1
# Re-install dependencies
pip install -r requirements.txt
```

### ❌ "Cannot connect to MySQL / Access denied"
**Cause:** Wrong credentials in `.env` or MySQL is not running.
1. Start MySQL service: `net start mysql80`
2. Verify credentials in `.env` match your MySQL setup
3. Re-run: `python setup_database.py`

### ❌ "ImportError: No module named scapy" or live capture fails
**Cause:** Npcap not installed (Windows).
1. Download Npcap from [npcap.com](https://npcap.com/#download)
2. During install, check **"WinPcap API-compatible mode"**
3. Restart your terminal and try again

### ❌ Frontend shows CORS error or can't reach the API
**Cause:** Backend not running, or origin mismatch.
1. Make sure `python app.py` is running in a separate terminal
2. Ensure the frontend runs on port `5173` (default Vite port)
3. Check `app.py` top — allowed origins are `localhost:5173` and `localhost:3000`

### ❌ "PCAP file not found" in Simulation mode
**Cause:** PCAP file path is wrong or file is missing.
1. Place your `.pcap` file inside the `pcaps/` folder
2. In the Admin panel, enter just the **filename** (e.g., `test_attack.pcap`), not the full path
3. Or generate a test file: `python generate_test_pcap.py`

### ❌ Dashboard shows all zeros / no data
**Cause:** Monitoring engine is not running.
1. Log in to the dashboard
2. Navigate to the **Admin** panel
3. Select a mode (Simulation recommended for testing)
4. Click **Start Monitoring**

### ⚙️ List Available Network Interfaces (for Live Mode)
```bash
python list_interfaces.py
```
This will print all available interfaces (e.g., `Wi-Fi`, `Ethernet`, `lo`).

---

## 📝 Quick Start Checklist

- [ ] Python 3.10+ installed
- [ ] Node.js 18+ installed
- [ ] MySQL 8.0+ installed and running
- [ ] Npcap installed (Windows — required for live capture)
- [ ] Virtual environment created and activated
- [ ] `pip install -r requirements.txt` completed
- [ ] `python setup_database.py` run successfully
- [ ] `.env` file updated with correct DB credentials
- [ ] `npm install` run inside `frontend/` folder
- [ ] Terminal 1: `python app.py` running
- [ ] Terminal 2: `cd frontend && npm run dev` running
- [ ] Browser open at `http://localhost:5173`
- [ ] Logged in with `admin` / `admin123`
- [ ] Monitoring started from Admin panel

---

## 👨‍💻 Tech Stack Summary

```
Backend:   Python 3.10, Flask 3.1, Scapy 2.6, scikit-learn 1.6
Database:  MySQL 8.x (via mysql-connector-python)
Frontend:  React 19, Vite 7, TailwindCSS 3, Chart.js 4, Axios
Auth:      bcrypt + Flask sessions (cookie-based)
```

---

*For architecture details, see [ARCHITECTURE.md](ARCHITECTURE.md)*
