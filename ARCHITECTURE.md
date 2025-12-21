# NIDS Architecture Documentation

## 🏗️ System Architecture

### Overview
The NIDS (Network Intrusion Detection System) is a complete web application that monitors network traffic, detects threats using ML models, and provides real-time dashboards and alert management.

### Component Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    Flask Web Application                 │
│  (app.py - Routes, Authentication, API Endpoints)       │
└──────────────┬──────────────────────────────────────────┘
               │
    ┌──────────┴──────────┐
    │                     │
┌───▼──────┐      ┌───────▼────────┐
│ Database │      │  Services      │
│ (MySQL)  │      │  Layer         │
└──────────┘      └───────┬─────────┘
                         │
        ┌────────────────┼────────────────┐
        │                │                │
┌───────▼────┐  ┌────────▼──────┐  ┌─────▼──────────┐
│  Email     │  │  Detection     │  │  Traffic       │
│  Service   │  │  Service       │  │  Monitor       │
└────────────┘  └────────┬───────┘  └─────┬──────────┘
                         │                │
                    ┌────▼───────────────▼────┐
                    │   ML Models              │
                    │  (Threat + DDoS)        │
                    └──────────────────────────┘
                         │
                    ┌────▼───────────────┐
                    │  Flow Engine        │
                    │  (Packet Capture)  │
                    └─────────────────────┘
```

## 📦 Component Details

### 1. Flask Application (`app.py`)
**Responsibilities:**
- HTTP request handling
- Route definitions (dashboard, admin, API)
- Session management
- Authentication middleware

**Key Routes:**
- `/` - Public dashboard
- `/admin/login` - Admin authentication
- `/admin` - Admin panel
- `/api/dashboard/*` - Real-time data APIs
- `/api/admin/*` - Admin management APIs

### 2. Database Layer (`models/db.py`)
**Responsibilities:**
- MySQL connection management
- CRUD operations for all tables
- Query execution and result formatting
- Password verification

**Tables:**
- `admins` - Admin user accounts
- `alerts` - Detection alerts with metadata
- `traffic_stats` - Time-series traffic statistics
- `system_settings` - Configuration key-value store
- `alert_state` - State tracking (anti-spam)

### 3. Detection Service (`utils/detection_service.py`)
**Two-Stage ML Detection:**

**Stage 1: Threat Detection**
- Uses `ThreatDeployModel.pkl`
- Calculates threat probability (0.0 - 1.0)
- Threshold: 0.7 (configurable)

**Stage 2: DDoS Prediction**
- Only runs if threat detected
- Uses `DDoSDeployModel.pkl`
- Binary classification (0 or 1)
- Additional check: flow count >= 50

**State Management:**
- NORMAL → THREAT → DDOS
- State transitions trigger alerts
- Threat latching (3-second hold)

### 4. Email Service (`utils/email_service.py`)
**Features:**
- SMTP email sending (Gmail compatible)
- State-based alerts (no spam)
- Cooldown mechanism (60s default)
- Alert on state change only

**Alert Types:**
- Threat detected (THREAT state)
- DDoS detected (DDOS state)
- State cleared (NORMAL)

### 5. Traffic Monitor (`utils/traffic_monitor.py`)
**Modes:**
- **Live Mode**: Real-time packet capture via Scapy
- **Simulation Mode**: PCAP file replay

**Flow Processing:**
1. Capture packets (live or from PCAP)
2. Build flows (5-tuple: src_ip, dst_ip, sport, dport, protocol)
3. Expire flows after 2 seconds of inactivity
4. Process expired flows through detection
5. Update statistics and save to database

### 6. Frontend Components

**Templates:**
- `base.html` - Base layout with navigation
- `dashboard.html` - Real-time monitoring dashboard
- `admin_login.html` - Authentication page
- `admin_panel.html` - Admin overview
- `admin_alerts.html` - Alert management
- `admin_settings.html` - System configuration

**JavaScript:**
- `dashboard.js` - Real-time updates, Chart.js integration
- `admin_panel.js` - Admin controls
- `admin_alerts.js` - Alert filtering and export
- `admin_settings.js` - Settings management

**Charts (Chart.js):**
- Traffic over time (line chart)
- Threat probability timeline
- Protocol distribution (doughnut)
- Attack event timeline (bar)

## 🔄 Data Flow

### Detection Flow
```
Packet → Flow Builder → Flow Expiration → Detection Service
                                              │
                                              ├─→ Stage 1: Threat Detection
                                              │
                                              └─→ Stage 2: DDoS (if threat)
                                                      │
                                                      └─→ State Update
                                                              │
                                                              ├─→ Database (Alert)
                                                              └─→ Email (if state changed)
```

### Dashboard Flow
```
Browser → Flask Route → API Endpoint → Database Query
                                              │
                                              └─→ JSON Response → Chart Update
```

## 🔐 Security Features

1. **Authentication**: Session-based admin login
2. **Password Hashing**: Bcrypt support (demo uses plain text)
3. **SQL Injection Prevention**: Parameterized queries
4. **State-Based Alerts**: Prevents email spam
5. **Cooldown Mechanism**: Configurable alert cooldown

## 📊 State Management

### Network States
- **NORMAL**: No threats detected
- **THREAT**: Threat detected (Stage 1)
- **DDOS**: DDoS attack confirmed (Stage 2)

### State Transitions
```
NORMAL ──[threat_score >= 0.7]──> THREAT
THREAT ──[ddos_score >= 0.5 OR flows >= 50]──> DDOS
THREAT ──[no threat for 3s]──> NORMAL
DDOS ──[no threat for 3s]──> NORMAL
```

### Alert State Tracking
- `alert_state` table tracks current state
- Prevents duplicate alerts
- Cooldown prevents spam
- State changes trigger emails

## 🎯 Severity Classification

**LOW:**
- Threat score < 0.75
- Flow count < 50

**MEDIUM:**
- Threat score >= 0.75
- OR flow count >= 50

**HIGH:**
- DDoS score >= 0.8
- OR flow count >= 100
- OR threat score >= 0.85

## 🔧 Configuration

### Database Settings
- Detection mode (simulation/live)
- Email enabled/disabled
- SMTP configuration
- Thresholds (threat, DDoS)
- Alert cooldown

### Runtime Configuration
- Network interface (live mode)
- PCAP file path (simulation)
- Update intervals (dashboard: 3s, stats: 5s)

## 📈 Performance Considerations

1. **Database Indexing**: Timestamps and alert types indexed
2. **In-Memory Caching**: Event log (last 100 events)
3. **Async Processing**: Traffic monitoring in background threads
4. **Chart Optimization**: Limited data points (last 30)
5. **Connection Pooling**: MySQL connection reuse

## 🧪 Testing Strategy

1. **Simulation Mode**: Use PCAP files for reproducible testing
2. **Live Mode**: Test with real network traffic
3. **Threshold Tuning**: Adjust in Admin Panel → Settings
4. **Email Testing**: Use test SMTP server or Gmail

## 🚀 Deployment Considerations

1. **Production Checklist:**
   - Change default admin password
   - Use strong SECRET_KEY
   - Enable HTTPS
   - Secure MySQL credentials
   - Configure proper SMTP
   - Set up monitoring/backups

2. **Scaling:**
   - Use production WSGI server (Gunicorn/uWSGI)
   - Database connection pooling
   - Redis for session storage
   - Load balancer for multiple instances

---

**This architecture provides a production-ready, modular, and scalable NIDS implementation.**

