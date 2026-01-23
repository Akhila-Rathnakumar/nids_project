# Network Intrusion Detection System (NIDS) - React + Python

A complete AI-based Network Intrusion Detection System featuring a modern React frontend and a robust Flask backend with MySQL integration.

## 🎯 Features

- **Modern UI**: Built with React, Vite, and Tailwind CSS.
- **Real-Time Dashboard**: Live network monitoring with interactive charts (Chart.js).
- **Admin Panel**: Complete alert management and system configuration.
- **Two-Stage ML Detection**: Threat detection → DDoS prediction.
- **Dual Mode**: Live network capture or PCAP simulation.
- **Security**: Admin authentication and secure API endpoints.

## 🆕 Advanced Detection Features

| Feature | Description |
|---------|-------------|
| **HTTP Flood Detection** | Detects excessive HTTP requests per IP (Layer 7) |
| **Multi-Vector Attack** | Identifies combined attack types (SYN + UDP = MULTI_VECTOR) |
| **IP Reputation Scoring** | Tracks threat score per IP (LOW/MEDIUM/HIGH risk) |
| **Severity Classification** | Assigns LOW, MEDIUM, HIGH, CRITICAL based on behavior |
| **Simulated Mitigation** | Marks IPs as THROTTLED, BLOCKED, or BLACKHOLED (no real blocking) |
| **Mitigation Dashboard** | Visual table showing flagged IPs and mitigation status |

> ⚠️ **Note**: All mitigation is **SIMULATED** for demonstration purposes. No real traffic blocking occurs.

## 📋 Prerequisites

- **Node.js** (v16+) & **npm**
- **Python** 3.8+
- **MySQL** 5.7+ or MariaDB 10.3+
- **libpcap** (for live capture, usually pre-installed on Linux/Mac, `npcap` on Windows)

## 🚀 Installation

### 1. Database Setup
1. Create database and user:
   ```sql
   CREATE DATABASE nids_db;
   CREATE USER 'nids_user'@'localhost' IDENTIFIED BY 'your_password';
   GRANT ALL PRIVILEGES ON nids_db.* TO 'nids_user'@'localhost';
   FLUSH PRIVILEGES;
   ```
2. Import schema:
   ```bash
   mysql -u nids_user -p nids_db < db/schema.sql
   ```

### 2. Backend Setup (Flask)
1. Navigate to the root folder:
   ```bash
   cd "Threat and ddos"
   ```
2. Create and activate virtual environment:
   ```bash
   python -m venv venv
   # Windows
   ./venv/Scripts/activate
   # Linux/Mac
   source venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Create `.env` file from example or set environment variables:
   ```env
   DB_HOST=localhost
   DB_USER=root
   DB_PASSWORD=your_database_password
   DB_NAME=nids_db
   SECRET_KEY=your_secret_key
   ```

### 3. Frontend Setup (React)
1. Navigate to `frontend` folder:
   ```bash
   cd frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```

## 🏃 Events & Running

### Start Backend
In the root directory:
```bash
python app.py
```
*Backend runs on http://localhost:5000*

### Start Frontend
In `frontend` directory:
```bash
npm run dev
```
*Frontend runs on http://localhost:5173*

**Access the application at http://localhost:5173**

## 🔧 Configuration
- **Simulation Mode**: Replays `.pcap` files from the `pcaps/` folder.
- **Live Mode**: Monitors real interface. Requires Admin/Root privileges.
- **Settings**: Configure thresholds and email alerts in the Admin Panel.

## 🐛 Troubleshooting
- **Database Error**: Ensure MySQL is running and `.env` credentials are correct.
- **CORS Error**: Ensure both Backend and Frontend servers are running. The Frontend proxies `/api` requests to port 5000.
- **Build Error**: If `npm run build` fails, try deleting `node_modules` and re-running `npm install`.

## � Project Structure
```
├── app.py                 # Flask Backend API
├── db/                    # Database Schema
├── frontend/              # React Application
│   ├── src/
│   │   ├── components/    # Reusable UI components
│   │   ├── pages/         # Page views (Dashboard, Admin)
│   │   └── Layout.jsx     # Main App Shell
│   └── vite.config.js     # Frontend Config
├── models/                # ML Models
└── utils/                 # Detection Services
```
