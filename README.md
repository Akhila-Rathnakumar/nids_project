# 🛡️ IntrusionX — AI-Powered Network Intrusion Detection System

IntrusionX is a full-stack, real-time Network Intrusion Detection System (NIDS) that uses machine learning to detect and classify network threats including DDoS attacks, port scans, and brute-force intrusions. It captures live network traffic or replays PCAP files, runs a two-stage ML pipeline (Random Forest + XGBoost) for threat classification, and presents results through a rich, real-time dashboard with incident timelines, SHAP-based explainability, and automated email alerts.

Built with a Python Flask backend for packet processing and ML inference, a React frontend for real-time visualization, and MySQL for persistent storage, IntrusionX provides a complete monitoring solution from packet capture to actionable threat intelligence.

---

## ✨ Features

- **Two-Stage ML Detection** — Binary Random Forest gate (Normal vs. Attack) followed by a 4-class XGBoost threat classifier (Normal, DDoS, PortScan, BruteForce)
- **4-State Detection Engine** — System transitions between `NORMAL`, `THREAT`, `DDOS_PREDICTED`, and `DDOS_DETECTED` based on model probabilities with moving-average smoothing
- **Live Packet Capture** — Real-time network monitoring via Scapy with configurable interface selection
- **PCAP Simulation Mode** — Replay recorded network captures with adjustable speed and optional looping
- **Real-Time Dashboard** — Traffic charts, protocol distribution, threat probability timeline, top sources, target ports, packet size distribution, and more
- **Incident Timeline** — Visual lifecycle tracking: Start → Escalation → Recovery with duration calculation
- **Live Packet Inspector** — Flow-level table with per-flow ML predictions, confidence scores, and click-to-inspect detail modals
- **AI Explainability (XAI)** — SHAP TreeExplainer integration showing which features contributed to each threat classification
- **Suspicious IP Tracking** — Per-IP risk scoring (LOW → MEDIUM → HIGH → CRITICAL) with alert history and simulated blocking
- **Simulated Mitigation** — Automatic BLACKHOLE/BLOCK/THROTTLE actions based on threat severity
- **Email Alerts** — SMTP-based notifications with cooldown mechanism and admin recipient lookup
- **Heuristic Detectors** — Rate-based SYN Flood, UDP Flood, ICMP Flood, HTTP Flood, Port Scan, and Brute-Force detection as supplementary signals
- **In-Flight Inference** — ML analysis of active, long-lived flows before they expire
- **Session Authentication** — Secure admin login with profile management and session heartbeat

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| **Backend** | Python 3.10+, Flask 3.1, Scapy 2.6 |
| **Machine Learning** | Random Forest, XGBoost, scikit-learn 1.6, SHAP 0.45 |
| **Database** | MySQL 8.0 (mysql-connector-python) |
| **Frontend** | React 19, Vite 7, TailwindCSS 3.4, Chart.js 4.5 |
| **Icons** | lucide-react |
| **HTTP Client** | Axios |

---

## 🚀 Installation

### Prerequisites

- **Python 3.10+** with pip
- **Node.js 18+** with npm
- **MySQL 8.0+** running locally
- **Npcap** (Windows) or **libpcap** (Linux) for live packet capture
- Administrator/root privileges for raw socket access

### Step 1: Clone the Repository

```bash
git clone https://github.com/Akshaykumarpv03/Network-Intrusion-Detection-System.git
cd Network-Intrusion-Detection-System
```

### Step 2: Set Up Python Virtual Environment

```bash
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate
```

### Step 3: Install Python Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Set Up MySQL Database

**Option A: Interactive setup**
```bash
python setup_database.py
```

**Option B: Auto setup**
```bash
python setup_database_auto.py
```

**Option C: Manual**
```bash
mysql -u root -p < db/schema.sql
```

### Step 5: Configure Environment Variables

Create or edit the `.env` file in the project root:

```env
# Database
DB_HOST=localhost
DB_USER=your_mysql_user
DB_PASSWORD=your_mysql_password
DB_NAME=nids_new2
DB_PORT=3306

# Flask
SECRET_KEY=change-this-to-a-random-secret

# Email Alerts (Gmail example)
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SENDER_EMAIL=your_email@gmail.com
SENDER_PASSWORD=your_app_password
ENABLE_EMAIL_ALERTS=True
EMAIL_COOLDOWN_SEC=300
```

### Step 6: Start the Backend

```bash
python app.py
```

The Flask server starts on `http://127.0.0.1:5000`.

### Step 7: Install & Start the Frontend

```bash
cd frontend
npm install
npm run dev
```

The React dev server starts on `http://localhost:5173`.

---

## 📖 Usage

### Login

Navigate to `http://localhost:5173` and click **Login**.

- **Default credentials**: `admin` / `admin123`

### Start Monitoring

1. Go to **Admin Panel** from the sidebar
2. Choose a detection mode:
   - **Simulation**: Select a PCAP file from the `pcaps/` directory for replay
   - **Live**: Select your network interface for real-time capture
3. Click **Start Monitoring**

### Dashboard States

| State | Meaning | Visual |
|---|---|---|
| 🟢 `NORMAL` | All traffic within expected bounds | Green banner |
| ⚠️ `THREAT` | Non-DDoS attack detected (PortScan, BruteForce, etc.) | Orange banner |
| ⚠️ `DDOS_PREDICTED` | Early DDoS signature (probability 0.50–0.75) | Amber banner |
| 🚨 `DDOS_DETECTED` | Confirmed DDoS attack (probability ≥ 0.75) | Red banner with confidence |

### Key Pages

- **Dashboard** — Real-time charts, status cards, incident timeline, live packet inspector
- **Admin Panel** — Start/stop monitoring, select mode and PCAP files
- **Alerts** — Filterable alert history by type, severity, and IP address
- **Security Watchlist** — Track and manage suspicious IPs with risk scoring
- **AI Explainer** — SHAP-based feature contribution analysis for any flow
- **Settings** — Configure detection thresholds, email settings, and SMTP

---

## 🤖 Machine Learning Models

### Binary Model (`models/model_binary.pkl`)

- **Algorithm**: Random Forest (`RandomForestClassifier`)
- **Purpose**: Fast first-gate classifier — P(attack) < 0.50 = NORMAL
- **Training**: Balanced dataset from sniffer-aligned PCAP captures

### Multi-Class Threat Model (`models/model_threat.pkl`)

- **Algorithm**: XGBoost (`multi:softprob`, 4 classes)
- **Classes**: Normal, DDoS, PortScan, BruteForce
- **Training**: User PCAP data + CICIDS2017 attack samples

### 27-Feature Schema

Both models use the same 27 network flow features aligned to CICFlowMeter format:

```
Flow Duration, Total Fwd/Bwd Packets, Total Length Fwd/Bwd,
Fwd/Bwd Packet Length (Max/Min/Mean), Flow Bytes/s, Flow Packets/s,
Flow IAT (Mean/Std), Fwd/Bwd IAT Mean, SYN/ACK/URG Flag Count,
Average Packet Size, Avg Fwd Segment Size, Active Mean, Idle Mean,
Init Win Bytes (Fwd/Bwd), Min Seg Size Forward
```

### Retraining

Use the training notebook in `model_traing_code/nids_training_notebook.py` to retrain models with new datasets. The notebook supports Kaggle/Colab execution.

---

## 🔧 Troubleshooting

| Issue | Solution |
|---|---|
| **Port 5000 already in use** | Kill the process using port 5000, or Flask will auto-probe ports 5001–5010 |
| **Frontend can't connect to backend** | The frontend auto-discovers the backend on ports 5000–5010. Ensure both are running |
| **Database connection failed** | Verify MySQL is running, credentials in `.env` are correct, and `nids_new2` database exists |
| **Scapy permission denied** | Run with administrator/root privileges for raw socket access |
| **No traffic in Dashboard** | Start monitoring from Admin Panel. For simulation, ensure PCAPs exist in `pcaps/` |
| **Email alerts not sending** | Check SMTP credentials in `.env`. For Gmail, use an App Password |

---

## 📁 Project Structure

```
├── app.py                      # Flask backend — routes, auth, API
├── capture/gateway_sniffer.py  # Packet capture, ML inference, state machine
├── flow_engine/                # Flow building and aggregation
├── inference/                  # Feature mapping and prediction wrappers
├── prediction/                 # MultiClassIDS compatibility layer
├── models/                     # ML model .pkl files and database class
├── utils/                      # Detection service, email, IP tracker, SHAP
├── db/schema.sql               # MySQL schema (7 tables)
├── frontend/src/               # React SPA (Dashboard, Admin, Alerts, etc.)
├── pcaps/                      # Sample PCAP files for simulation
└── model_traing_code/          # ML training notebook
```

---

## 📄 License

This project is developed as a final-year academic project. All rights reserved.
