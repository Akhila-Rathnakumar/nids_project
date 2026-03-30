-- =========================
-- NIDS DATABASE SCHEMA (MySQL)
-- =========================

CREATE DATABASE IF NOT EXISTS nids_new2 CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE nids_new2;

-- =========================
-- ADMINS TABLE
-- =========================
CREATE TABLE IF NOT EXISTS admins (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP NULL,
    is_active BOOLEAN DEFAULT TRUE
) ENGINE=InnoDB;

-- =========================
-- ALERTS TABLE (UPDATED)
-- =========================
-- Changed ENUMs to VARCHAR to support all attack types (SYN, UDP, PORTSCAN, etc.)
CREATE TABLE IF NOT EXISTS alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    alert_type VARCHAR(50) NOT NULL, 
    severity VARCHAR(20) NOT NULL,   
    src_ip VARCHAR(45),
    dst_ip VARCHAR(45),
    threat_score DECIMAL(5, 3),
    ddos_score DECIMAL(5, 3),
    flow_count INT,
    packet_count INT,
    byte_count BIGINT,
    protocol VARCHAR(10),
    message TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_created_at (created_at),
    INDEX idx_alert_type (alert_type),
    INDEX idx_severity (severity)
) ENGINE=InnoDB;

-- =========================
-- TRAFFIC_STATS TABLE (UPDATED)
-- =========================
-- Changed ENUM to VARCHAR for flexibility
CREATE TABLE IF NOT EXISTS traffic_stats (
    id INT AUTO_INCREMENT PRIMARY KEY,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    active_flows INT DEFAULT 0,
    total_packets INT DEFAULT 0,
    total_bytes BIGINT DEFAULT 0,
    threat_probability DECIMAL(5, 3) DEFAULT 0.0,
    ddos_probability DECIMAL(5, 3) DEFAULT 0.0,
    network_status VARCHAR(20) DEFAULT 'NORMAL',
    protocol_distribution JSON,
    INDEX idx_timestamp (timestamp)
) ENGINE=InnoDB;

-- =========================
-- SYSTEM_SETTINGS TABLE
-- =========================
CREATE TABLE IF NOT EXISTS system_settings (
    id INT AUTO_INCREMENT PRIMARY KEY,
    setting_key VARCHAR(50) UNIQUE NOT NULL,
    setting_value TEXT,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_setting_key (setting_key)
) ENGINE=InnoDB;

-- =========================
-- ALERT_STATE TABLE
-- =========================
CREATE TABLE IF NOT EXISTS alert_state (
    id INT AUTO_INCREMENT PRIMARY KEY,
    state_type VARCHAR(20) NOT NULL,
    last_alert_time TIMESTAMP NULL,
    cooldown_seconds INT DEFAULT 60,
    is_active BOOLEAN DEFAULT FALSE,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY unique_state (state_type)
) ENGINE=InnoDB;

-- =========================
-- SUSPICIOUS IPS TRACKER
-- =========================
CREATE TABLE IF NOT EXISTS suspicious_ips (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ip_address VARCHAR(50) NOT NULL,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    total_alerts INT DEFAULT 0,
    max_threat_score FLOAT DEFAULT 0.0,
    risk_level VARCHAR(20) DEFAULT 'LOW',
    attack_types JSON,
    is_blocked BOOLEAN DEFAULT FALSE,
    notes TEXT,
    UNIQUE KEY unique_ip (ip_address)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS ip_alert_history (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ip_address VARCHAR(50) NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    alert_type VARCHAR(100),
    threat_score FLOAT,
    ddos_score FLOAT,
    dst_ip VARCHAR(50),
    dst_port INT,
    protocol VARCHAR(20),
    shap_summary TEXT
) ENGINE=InnoDB;

-- =========================
-- INITIAL DATA
-- =========================

INSERT INTO admins (username, email, password_hash) 
VALUES ('admin', 'admin@nids.local', 'admin123')
ON DUPLICATE KEY UPDATE username=username;

INSERT INTO system_settings (setting_key, setting_value) VALUES
    ('detection_mode', 'simulation'),
    ('email_enabled', 'true'),
    ('email_smtp_host', 'smtp.gmail.com'),
    ('email_smtp_port', '587'),
    ('email_smtp_user', ''),
    ('email_smtp_password', ''),
    ('email_admin', 'admin@nids.local'),
    ('threat_threshold', '0.7'),
    ('ddos_threshold', '0.5'),
    ('alert_cooldown', '60')
ON DUPLICATE KEY UPDATE setting_key=setting_key;

INSERT INTO alert_state (state_type, is_active) VALUES
    ('NORMAL', TRUE),
    ('THREAT', FALSE),
    ('DDOS', FALSE)
ON DUPLICATE KEY UPDATE state_type=state_type;
