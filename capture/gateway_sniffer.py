import time
import threading
import os
import builtins
from collections import defaultdict, deque, Counter
import numpy as np
from scapy.all import sniff, IP, TCP, UDP, ICMP, rdpcap, Ether, PcapReader
from flow_engine.flow_builder import flow_key, update_flow, expire_flows, flows, flow_lock, FLOW_TIMEOUT
from flow_engine.aggregator import reset_aggregates
from utils.email_service import email_alerts
from utils.engine_history import clear_history, record_snapshot
from utils.detection_service import detection_service, THREAT_THRESHOLD, PREDICTED_THRESHOLD
import ipaddress


def print(*args, **kwargs):
    try:
        return builtins.print(*args, **kwargs)
    except UnicodeEncodeError:
        safe_args = [str(arg).encode("ascii", "ignore").decode("ascii") for arg in args]
        return builtins.print(*safe_args, **kwargs)

# =========================
# INTEGRATION EXPORTS
# =========================
ENGINE_STATE = {
    "current_state": "NORMAL",
    "threat_type": None,
    "threat_score": 0.0,
    "ddos_score": 0.0,
    "running": False,
    "data_source": "LIVE", # NEW: Source Indicator
    "total_packets": 0,
    "total_bytes": 0,
    "active_flows": 0,
    "protocol_distribution": {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0},
    "top_sources": {},
    "target_ports": {},
    "packet_sizes": {"small": 0, "medium": 0, "large": 0},
    "last_update": time.time()
}
EVENT_LOG = deque(maxlen=50)
PENDING_ALERTS = deque()
ENGINE_RUN_ID = 0

# NEW: Live Packet Inspector — stores last N flows with ML scores
ACTIVE_FLOWS_DETAIL = deque(maxlen=50)
DETAILED_FLOWS = {}
detailed_flow_lock = threading.Lock()

# NEW: Incident Timeline — tracks alert lifecycle
INCIDENT_TIMELINE = {
    "start_time": None,
    "escalation_time": None,
    "recovery_time": None,
    "current_incident_type": None,
    "history": deque(maxlen=10)  # last 10 incidents
}


def _conversation_key(src_ip, dst_ip, src_port, dst_port, protocol):
    endpoint_a = (str(src_ip), int(src_port))
    endpoint_b = (str(dst_ip), int(dst_port))
    ordered = sorted((endpoint_a, endpoint_b), key=lambda item: (item[0], item[1]))
    return (ordered[0][0], ordered[0][1], ordered[1][0], ordered[1][1], str(protocol))


def _safe_packet_timestamp(packet):
    packet_time = getattr(packet, "time", None)
    try:
        return float(packet_time) if packet_time is not None else time.time()
    except (TypeError, ValueError):
        return time.time()


def _update_detailed_flow(src_ip, dst_ip, src_port, dst_port, protocol, packet_size, timestamp, tcp_flags=None, window_size=0):
    key = _conversation_key(src_ip, dst_ip, src_port, dst_port, protocol)

    with detailed_flow_lock:
        flow = DETAILED_FLOWS.get(key)
        if flow is None:
            flow = {
                "src_ip": str(src_ip),
                "dst_ip": str(dst_ip),
                "src_port": int(src_port),
                "dst_port": int(dst_port),
                "protocol": str(protocol),
                "initiator": (str(src_ip), int(src_port)),
                "responder": (str(dst_ip), int(dst_port)),
                "start_time": timestamp,
                "last_seen": timestamp,
                "last_analyzed_time": 0.0,
                "packets": [],
                "timestamps": [],
            }
            DETAILED_FLOWS[key] = flow

        direction = "fwd" if (str(src_ip), int(src_port)) == flow["initiator"] else "bwd"
        flow["last_seen"] = timestamp
        flow["packets"].append(
            {
                "direction": direction,
                "size": int(packet_size),
                "timestamp": float(timestamp),
                "flags": {
                    "SYN": bool((tcp_flags or {}).get("SYN", False)),
                    "ACK": bool((tcp_flags or {}).get("ACK", False)),
                    "URG": bool((tcp_flags or {}).get("URG", False)),
                },
                "window_size": int(window_size or 0),
            }
        )
        flow["timestamps"].append(float(timestamp))


def _detail_state_to_flow(flow_state):
    packets = list(flow_state.get("packets", []))
    timestamps = list(flow_state.get("timestamps", []))
    duration = max((timestamps[-1] - timestamps[0]) if len(timestamps) >= 2 else 0.000001, 0.000001)

    return {
        "src_ip": flow_state.get("src_ip"),
        "dst_ip": flow_state.get("dst_ip"),
        "src_port": flow_state.get("src_port", 0),
        "dst_port": flow_state.get("dst_port", 0),
        "protocol": flow_state.get("protocol", "TCP"),
        "start_time": flow_state.get("start_time", time.time()),
        "last_seen": flow_state.get("last_seen", time.time()),
        "duration": duration,
        "packet_count": len(packets),
        "byte_count": sum(int(packet.get("size", 0)) for packet in packets),
        "packets": packets,
        "timestamps": timestamps,
    }


def _expire_detailed_flows(force=False):
    expired = []
    now = time.time()

    with detailed_flow_lock:
        for key, flow_state in list(DETAILED_FLOWS.items()):
            if not force and (now - flow_state.get("last_seen", now)) <= FLOW_TIMEOUT:
                continue

            src_port = int(flow_state.get("src_port", 0))
            dst_port = int(flow_state.get("dst_port", 0))
            if src_port == 53 or dst_port == 53:
                del DETAILED_FLOWS[key]
                continue

            expired.append(_detail_state_to_flow(flow_state))
            del DETAILED_FLOWS[key]

    return expired


def _build_features(flow):
    """
    Build the 27-feature dict from a completed flow.
    flow is a dict with keys: packets, timestamps, src_ip, dst_ip,
    src_port, dst_port, protocol
    """
    packets = flow.get('packets', [])
    timestamps = flow.get('timestamps', [])

    if len(packets) < 3 or len(timestamps) < 2:
        return None

    # Separate forward and backward packets
    # Forward = src_ip matches flow initiator
    fwd_pkts = [p for p in packets if p.get('direction') == 'fwd']
    bwd_pkts = [p for p in packets if p.get('direction') == 'bwd']

    # If no direction tracking, split roughly by index
    if not fwd_pkts and not bwd_pkts:
        fwd_pkts = packets
        bwd_pkts = []

    fwd_sizes = [p.get('size', 0) for p in fwd_pkts]
    bwd_sizes = [p.get('size', 0) for p in bwd_pkts]
    all_sizes = [p.get('size', 0) for p in packets]

    # Flow duration in MICROSECONDS
    if len(timestamps) >= 2:
        duration_us = (timestamps[-1] - timestamps[0]) * 1_000_000
    else:
        duration_us = 1

    duration_sec = max(duration_us / 1_000_000, 0.000001)
    total_bytes = sum(all_sizes)
    total_packets = len(packets)

    # Inter-arrival times in MICROSECONDS
    iats = []
    for i in range(1, len(timestamps)):
        iats.append((timestamps[i] - timestamps[i - 1]) * 1_000_000)

    fwd_times = sorted([p.get('timestamp', 0) for p in fwd_pkts])
    bwd_times = sorted([p.get('timestamp', 0) for p in bwd_pkts])

    fwd_iats = [(fwd_times[i] - fwd_times[i - 1]) * 1_000_000 for i in range(1, len(fwd_times))]
    bwd_iats = [(bwd_times[i] - bwd_times[i - 1]) * 1_000_000 for i in range(1, len(bwd_times))]

    # Flag counts
    syn_count = sum(1 for p in packets if p.get('flags', {}).get('SYN', False))
    ack_count = sum(1 for p in packets if p.get('flags', {}).get('ACK', False))
    urg_count = sum(1 for p in packets if p.get('flags', {}).get('URG', False))

    # TCP window sizes from first packets
    init_win_fwd = 0
    init_win_bwd = 0
    for p in fwd_pkts:
        if p.get('window_size', 0) > 0:
            init_win_fwd = p.get('window_size', 0)
            break
    for p in bwd_pkts:
        if p.get('window_size', 0) > 0:
            init_win_bwd = p.get('window_size', 0)
            break

    def safe_mean(lst):
        return float(np.mean(lst)) if lst else 0.0

    def safe_std(lst):
        return float(np.std(lst)) if lst else 0.0

    def safe_max(lst):
        return float(max(lst)) if lst else 0.0

    def safe_min(lst):
        return float(min(lst)) if lst else 0.0

    features = {
        'Flow Duration': float(duration_us),
        'Total Fwd Packets': float(len(fwd_pkts)),
        'Total Backward Packets': float(len(bwd_pkts)),
        'Total Length of Fwd Packets': float(sum(fwd_sizes)),
        'Total Length of Bwd Packets': float(sum(bwd_sizes)),
        'Fwd Packet Length Max': safe_max(fwd_sizes),
        'Fwd Packet Length Min': safe_min(fwd_sizes),
        'Fwd Packet Length Mean': safe_mean(fwd_sizes),
        'Bwd Packet Length Max': safe_max(bwd_sizes),
        'Bwd Packet Length Min': safe_min(bwd_sizes),
        'Bwd Packet Length Mean': safe_mean(bwd_sizes),
        'Flow Bytes/s': float(total_bytes / duration_sec),
        'Flow Packets/s': float(total_packets / duration_sec),
        'Flow IAT Mean': safe_mean(iats),
        'Flow IAT Std': safe_std(iats),
        'Fwd IAT Mean': safe_mean(fwd_iats),
        'Bwd IAT Mean': safe_mean(bwd_iats),
        'SYN Flag Count': float(syn_count),
        'ACK Flag Count': float(ack_count),
        'URG Flag Count': float(urg_count),
        'Average Packet Size': safe_mean(all_sizes),
        'Avg Fwd Segment Size': safe_mean(fwd_sizes),
        'Active Mean': float(duration_us / max(total_packets, 1)),
        'Idle Mean': safe_mean(iats) if iats else 0.0,
        'Init_Win_bytes_forward': float(init_win_fwd),
        'Init_Win_bytes_backward': float(init_win_bwd),
        'min_seg_size_forward': safe_min(fwd_sizes) if fwd_sizes else 20.0,
    }

    # CRITICAL — sanitize all values
    # Replace any inf or NaN with 0
    for key in features:
        value = features[key]
        if value != value or value == float('inf') or value == float('-inf'):
            features[key] = 0.0

    return features

def _next_engine_run_id():
    global ENGINE_RUN_ID
    ENGINE_RUN_ID += 1
    return ENGINE_RUN_ID


def reset_all_state():
    """Centralized state reset for both Live and Simulation modes"""
    global current_state, previous_state, last_alert_time, last_metrics_reset, last_state_log
    
    # Reset Metrics
    metrics["packets"] = 0
    metrics["bytes"] = 0
    metrics["protocols"].clear()
    metrics["src_ips"].clear()
    metrics["dst_ports"].clear()
    metrics["sizes"] = {"small": 0, "medium": 0, "large": 0}
    
    # Reset Trackers
    syn_tracker.clear()
    udp_tracker.clear()
    icmp_tracker.clear()
    portscan_tracker.clear()
    bruteforce_tracker.clear()
    http_tracker.clear()
    
    fan_in_tracker.clear()
    fan_out_tracker.clear()
    
    ip_reputation.clear()
    mitigation_status.clear()
    active_attacks.clear()
    
    with flow_lock:
        flows.clear()
        ACTIVE_FLOWS_DETAIL.clear()
    with detailed_flow_lock:
        DETAILED_FLOWS.clear()
        
    reset_aggregates()
    EVENT_LOG.clear()
    PENDING_ALERTS.clear()
    ACTIVE_FLOWS_DETAIL.clear()
    
    INCIDENT_TIMELINE["start_time"] = None
    INCIDENT_TIMELINE["escalation_time"] = None
    INCIDENT_TIMELINE["recovery_time"] = None
    INCIDENT_TIMELINE["current_incident_type"] = None
    INCIDENT_TIMELINE["history"].clear()
    
    current_state = "NORMAL"
    previous_state = "NORMAL"
    last_alert_time = 0.0
    last_metrics_reset = time.time()
    last_state_log = 0.0
    
    with engine_state_lock:
        ENGINE_STATE["current_state"] = "NORMAL"
        ENGINE_STATE["threat_type"] = None
        ENGINE_STATE["threat_score"] = 0.0
        ENGINE_STATE["ddos_score"] = 0.0
        ENGINE_STATE["total_packets"] = 0
        ENGINE_STATE["total_bytes"] = 0
        ENGINE_STATE["active_flows"] = 0
        ENGINE_STATE["protocol_distribution"] = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
        ENGINE_STATE["top_sources"] = {}
        ENGINE_STATE["target_ports"] = {}
        ENGINE_STATE["packet_sizes"] = {"small": 0, "medium": 0, "large": 0}
        ENGINE_STATE["last_update"] = time.time()
    clear_history()
    record_snapshot(ENGINE_STATE)
    update_engine_state()

# Global Metrics
metrics = {
    "packets": 0,
    "bytes": 0,
    "protocols": defaultdict(int),
    "src_ips": Counter(),
    "dst_ports": Counter(),
    "sizes": {"small": 0, "medium": 0, "large": 0}
}

PROTECTED_SUBNET = ipaddress.ip_network("10.216.146.0/24")
stop_sniffing = threading.Event()
engine_state_lock = threading.Lock()
metrics_lock = threading.Lock()

# =========================
# CONFIG
# =========================
SYN_WINDOW_SEC = 1.0; SYN_THRESHOLD = 50
UDP_WINDOW_SEC = 1.0; UDP_THRESHOLD = 200
ICMP_WINDOW_SEC = 1.0; ICMP_THRESHOLD = 200
PORTSCAN_WINDOW_SEC = 5.0; PORTSCAN_THRESHOLD = 20
BRUTE_WINDOW_SEC = 10.0; BRUTE_THRESHOLD = 10
HTTP_WINDOW_SEC = 1.0; HTTP_THRESHOLD = 100  # NEW: HTTP Flood threshold

# Simulation Demo Controls
SIM_SPEED = 1.0  # Multiplier: 0.5x (slow), 1.0x (real), 2.0x (fast)
SIM_LOOP = True  # Keep replaying for long demos

syn_tracker = defaultdict(lambda: deque())
udp_tracker = defaultdict(lambda: deque())
icmp_tracker = defaultdict(lambda: deque())
portscan_tracker = defaultdict(lambda: defaultdict(deque))
bruteforce_tracker = defaultdict(lambda: deque())
http_tracker = defaultdict(lambda: deque())  # NEW: HTTP Flood tracker

# NEW: Contextual Awareness Trackers
fan_in_tracker = defaultdict(set)   # {dst_ip: {set of unique src_ips}}
fan_out_tracker = defaultdict(set)  # {src_ip: {set of unique dst_ports}}

# =========================
# NEW: IP REPUTATION SYSTEM
# =========================
ip_reputation = defaultdict(lambda: {"score": 0, "level": "LOW", "alerts": 0, "last_seen": 0})

def update_ip_reputation(src_ip, alert_type):
    """Increment threat score for an IP based on suspicious activity."""
    rep = ip_reputation[src_ip]
    rep["alerts"] += 1
    rep["score"] = min(rep["score"] + 15, 100)  # Cap at 100
    rep["last_seen"] = time.time()
    
    # Classify risk level
    if rep["score"] >= 70: rep["level"] = "HIGH"
    elif rep["score"] >= 40: rep["level"] = "MEDIUM"
    else: rep["level"] = "LOW"
    
    return rep["level"]

# =========================
# NEW: MULTI-VECTOR DETECTION
# =========================
active_attacks = defaultdict(lambda: {"types": set(), "first_seen": 0})  # {dst_ip: {types, first_seen}}
MULTI_VECTOR_WINDOW = 5.0  # seconds

def check_multi_vector(dst_ip, attack_type):
    """Detect if multiple attack types are targeting the same destination."""
    now = time.time()
    record = active_attacks[dst_ip]
    
    # Reset if window expired
    if now - record["first_seen"] > MULTI_VECTOR_WINDOW:
        record["types"] = set()
        record["first_seen"] = now
    
    record["types"].add(attack_type)
    
    if len(record["types"]) >= 2:
        return True  # Multi-vector detected
    return False

# =========================
# NEW: SEVERITY CLASSIFICATION
# =========================
def calculate_severity(attack_type, src_ip, pps=0):
    """Calculate severity based on attack type, reputation, and packet rate."""
    rep_score = ip_reputation[src_ip]["score"]
    
    if attack_type in ["DDOS", "MULTI_VECTOR"] or rep_score >= 70 or pps > 1000:
        return "CRITICAL"
    elif attack_type in ["SYN", "UDP", "HTTP_FLOOD"] or rep_score >= 40 or pps > 500:
        return "HIGH"
    elif pps > 100:
        return "MEDIUM"
    return "LOW"

# =========================
# NEW: SIMULATED MITIGATION (NO REAL BLOCKING)
# =========================
mitigation_status = {}  # {ip: {"action": str, "time": float, "reason": str}}

def apply_simulated_mitigation(src_ip, severity, attack_type):
    """Mark IP with simulated mitigation action (dashboard display only)."""
    now = time.time()
    
    if severity == "CRITICAL":
        action = "BLACKHOLED"
    elif severity == "HIGH":
        action = "BLOCKED"
    elif severity == "MEDIUM":
        action = "THROTTLED"
    else:
        return None  # No mitigation for LOW severity
    
    mitigation_status[src_ip] = {
        "action": action,
        "time": now,
        "reason": attack_type,
        "severity": severity
    }
    
    print(f"🛡️ SIMULATED MITIGATION: {src_ip} → {action} (reason: {attack_type})")
    return action

# =========================
# STATE MANAGEMENT
# =========================
LOG_INTERVAL = 1.0
current_state = "NORMAL"
previous_state = "NORMAL"
last_state_log = 0.0
last_metrics_reset = time.time()
last_alert_time = 0.0
RESET_TIMEOUT = 5.0 # Seconds before returning to NORMAL

THREAT_THR, PREDICTED_THR = THREAT_THRESHOLD, PREDICTED_THRESHOLD
DDOS_THRESHOLD = PREDICTED_THRESHOLD # Confirming DDoS state at 0.75 probability
DDOS_THR = DDOS_THRESHOLD  # Backward-compatible alias used by API/routes

THREAT_PROB_WINDOW = deque(maxlen=10)

THREAT_STATE = "THREAT"
PREDICTED_STATE = "DDOS_PREDICTED"
DDOS_STATE = "DDOS_DETECTED"

def _determine_state(avg_prob, threat_type):
    """Return (state, display_threat_type) based on probability and threat type."""
    if avg_prob < 0.50:
        return "NORMAL", None
    
    is_ddos = threat_type in ["DDoS", "DoS", "DDoS Predicted", "DDoS Detected"] if threat_type else False
    
    # Skip "Normal" / "Benign" threat_type labels — never display "Normal Detected"
    is_benign_label = threat_type and threat_type.strip().lower() in ("normal", "benign")
    
    if avg_prob < 0.75:
        if is_ddos:
            return PREDICTED_STATE, "DDoS Predicted"
        else:
            if is_benign_label or not threat_type:
                return THREAT_STATE, "Threat Detected"
            return THREAT_STATE, f"{threat_type} Detected" if "Detected" not in threat_type else threat_type
    else:  # avg_prob >= 0.75
        if is_ddos:
            return DDOS_STATE, "DDoS Detected"
        else:
            if is_benign_label or not threat_type:
                return THREAT_STATE, "Threat Detected"
            return THREAT_STATE, f"{threat_type} Detected" if "Detected" not in threat_type else threat_type

def update_system_state(threat_prob, ddos_prob, flow_context, threat_type=None):
    """
    STRICT ML-DRIVEN STATE MACHINE.
    State is a pure function of Specialist Model Probabilities.
    """
    global current_state, last_alert_time
    now = time.time()
    
    # We unify threat and ddos prob into a single moving average for the system state
    THREAT_PROB_WINDOW.append(threat_prob)
    avg_prob = sum(THREAT_PROB_WINDOW) / max(1, len(THREAT_PROB_WINDOW))
    
    dst_ip = flow_context.get("dst_ip", "Unknown")
    proto = flow_context.get("protocol", "TCP")
    src_ip = flow_context.get("src_ip", "Unknown")
    
    # Identify Source for Logging
    source_prefix = "[LIVE]" if ENGINE_STATE.get("running") and not flows.get("is_sim") else "[SIMULATION]"

    new_state, display_threat_type = _determine_state(avg_prob, threat_type)

    if new_state != current_state and new_state != "NORMAL":
        last_alert_time = now
        print(f"\u26a0\ufe0f {source_prefix} VERDICT: {current_state} -> {new_state} (Avg P={avg_prob:.2f})")
        
        # Track timeline based on state transitions
        if current_state == "NORMAL":
            # First transition away from NORMAL — start a new incident
            INCIDENT_TIMELINE["start_time"] = time.strftime("%H:%M:%S")
            INCIDENT_TIMELINE["escalation_time"] = None
            INCIDENT_TIMELINE["recovery_time"] = None
        
        # Escalation: THREAT or DDOS_PREDICTED → DDOS_DETECTED
        if new_state == DDOS_STATE and current_state in (THREAT_STATE, PREDICTED_STATE):
            INCIDENT_TIMELINE["escalation_time"] = time.strftime("%H:%M:%S")
            
        INCIDENT_TIMELINE["current_incident_type"] = new_state
        current_state = new_state
        
        # Determine severity and log
        severity = "CRITICAL" if new_state == DDOS_STATE else "HIGH" if new_state == PREDICTED_STATE else "MEDIUM"
        log_event(f"ML VERDICT: {display_threat_type} on {dst_ip}", proto, severity, f"ML_{new_state}", dst_ip, avg_prob, avg_prob)
        
        update_engine_state()
        update_ip_reputation(src_ip, f"ML_{new_state}")
        apply_simulated_mitigation(src_ip, severity, f"ML_{new_state}")
        
        # TRIGGER EMAIL ALERT
        email_alerts.send_alert(f"{display_threat_type}", severity, src_ip, f"Intrusion detected targeting {dst_ip} via {proto}. Probability: {avg_prob:.4f}")

    if new_state == "NORMAL" and current_state != "NORMAL":
        pass  # Heartbeat thread handles recovery organically

    with engine_state_lock:
        ENGINE_STATE["current_state"] = new_state
        if display_threat_type:
            ENGINE_STATE["threat_type"] = display_threat_type

    return new_state
def update_engine_state():
    global current_state, metrics, last_metrics_reset
    
    active_count = len(flows)
    
    # Thread Safe read
    with metrics_lock:
        eng_total_pkg = metrics["packets"]
        eng_total_byte = metrics["bytes"]
        eng_proto_dist = dict(metrics["protocols"])
        eng_top_src = dict(metrics["src_ips"].most_common(5))
        eng_top_port = dict(metrics["dst_ports"].most_common(5))
        eng_sizes = dict(metrics["sizes"])

    with engine_state_lock:
        ENGINE_STATE["current_state"] = current_state
        ENGINE_STATE["total_packets"] = eng_total_pkg
        ENGINE_STATE["total_bytes"] = eng_total_byte
        ENGINE_STATE["active_flows"] = active_count
        ENGINE_STATE["protocol_distribution"] = eng_proto_dist
        
        ENGINE_STATE["top_sources"] = eng_top_src
        ENGINE_STATE["target_ports"] = eng_top_port
        ENGINE_STATE["packet_sizes"] = eng_sizes
        ENGINE_STATE["last_update"] = time.time()
        record_snapshot(ENGINE_STATE)
    
    # Heuristics used for Contextual Alerts (Not state changes)
    if active_count > 500:
        log_event(f"CONTEXT: High active connection count ({active_count})", "SYS", "MEDIUM", "RESOURCE_EXHAUSTION")

    # Reset per-period counters (Buffered at 5 seconds for smoother UI rendering)
    now = time.time()
    if now - last_metrics_reset >= 5.0:
        with metrics_lock:
            metrics["src_ips"].clear()
            metrics["dst_ports"].clear()
            metrics["sizes"] = {"small": 0, "medium": 0, "large": 0}
        last_metrics_reset = now

def log_event(message, protocol="N/A", severity="INFO", alert_type=None, dst_ip=None, threat_score=0.0, ddos_score=0.0):
    timestamp = time.strftime("%H:%M:%S")
    EVENT_LOG.append({
        "timestamp": timestamp, "message": message,
        "protocol": protocol, "severity": severity,
        "start_time": INCIDENT_TIMELINE.get("start_time"),
        "escalation_time": INCIDENT_TIMELINE.get("escalation_time"),
        "recovery_time": INCIDENT_TIMELINE.get("recovery_time")
    })
    if severity in ["HIGH", "CRITICAL"] and alert_type:
        PENDING_ALERTS.append({
            "alert_type": alert_type, "severity": severity, "message": message,
            "dst_ip": dst_ip, "protocol": protocol,
            "threat_score": float(threat_score),
            "ddos_score": float(ddos_score)
        })

def raise_alert(alert_type, dst_ip, protocol=None, src_ip=None):
    """Logs heuristic alerts without side-effecting the global state."""
    now = time.time()
    
    if alert_type == "PORTSCAN" and protocol == "UDP": alert_type = "UDP_FLOOD"
    
    # Update IP reputation
    if src_ip:
        update_ip_reputation(src_ip, alert_type)
    
    # Check for multi-vector attack
    check_multi_vector(dst_ip, alert_type)
    
    # Calculate severity & apply mitigation (Heuristic level)
    severity = calculate_severity(alert_type, src_ip or "0.0.0.0")
    if src_ip:
        apply_simulated_mitigation(src_ip, severity, alert_type)

    if severity in ["HIGH", "CRITICAL"]:
        log_event(f"Heuristic Alert: {alert_type} on {dst_ip}", protocol or "TCP", severity, alert_type, dst_ip)

def normal_state_heartbeat(run_id):
    global current_state, previous_state
    while run_id == ENGINE_RUN_ID and not stop_sniffing.is_set():
        # Auto-Reset Logic (Recovery)
        if current_state != "NORMAL" and (time.time() - last_alert_time > RESET_TIMEOUT):
            print("✅ Auto-resetting state to NORMAL")
            INCIDENT_TIMELINE["recovery_time"] = time.strftime("%H:%M:%S")
            INCIDENT_TIMELINE["history"].append({
                "start_time": INCIDENT_TIMELINE["start_time"],
                "escalation_time": INCIDENT_TIMELINE["escalation_time"],
                "recovery_time": INCIDENT_TIMELINE["recovery_time"],
                "incident_type": INCIDENT_TIMELINE["current_incident_type"]
            })
            current_state = "NORMAL"
            with engine_state_lock:
                ENGINE_STATE["threat_type"] = None

        # Organically decay Threat and DDoS scores so the dashboard graph returns to 0
        if current_state == "NORMAL":
            with engine_state_lock:
                if ENGINE_STATE["threat_score"] < THREAT_THR and ENGINE_STATE["ddos_score"] < DDOS_THR:
                    ENGINE_STATE["threat_type"] = None
                ENGINE_STATE["threat_score"] *= 0.98
                ENGINE_STATE["ddos_score"] *= 0.98
                if ENGINE_STATE["threat_score"] < 0.01: ENGINE_STATE["threat_score"] = 0.0
                if ENGINE_STATE["ddos_score"] < 0.01: ENGINE_STATE["ddos_score"] = 0.0
            
        update_engine_state() 
        if current_state == "NORMAL" and previous_state != "NORMAL":
            print("✅ STATE: NORMAL")
            log_event("Network returned to normal", "SYS", "INFO")
        previous_state = current_state
        
        # FIX: Replaced sleeping with an Event wait to avoid runaway Zombie Threads
        stop_sniffing.wait(1.0)

# =========================
# PACKET HANDLER
# =========================
def packet_handler(packet):
    # DEBUG PRINT: Show we touched a packet
    # print(f"DEBUG: Checking packet... IP Layer? {IP in packet}")

    if IP not in packet: 
        return # Skip non-IP packets

    # 1. Metrics & Counting
    pkt_len = len(packet)
    src = packet[IP].src
    dst = packet[IP].dst
    
    with metrics_lock:
        metrics["packets"] += 1
        metrics["bytes"] += pkt_len
        metrics["src_ips"][src] += 1
        if pkt_len < 64: metrics["sizes"]["small"] += 1
        elif pkt_len < 1000: metrics["sizes"]["medium"] += 1
        else: metrics["sizes"]["large"] += 1
    
    # Update Contextual Trackers

    now = time.time()
    dst = packet[IP].dst
    proto = "OTHER"; sport = 0; dport = 0

    tcp_flags = None
    window_size = 0
    if TCP in packet:
        proto = "TCP"
        with metrics_lock: metrics["protocols"]["TCP"] += 1
        tcp = packet[TCP]; sport = tcp.sport; dport = tcp.dport
        window_size = int(getattr(tcp, "window", 0) or 0)
        tcp_flags = {
            "syn": bool(tcp.flags & 0x02),
            "ack": bool(tcp.flags & 0x10),
            "urg": bool(tcp.flags & 0x20),
            "SYN": bool(tcp.flags & 0x02),
            "ACK": bool(tcp.flags & 0x10),
            "URG": bool(tcp.flags & 0x20),
        }
        with metrics_lock: metrics["dst_ports"][f"TCP/{dport}"] += 1
        # Update Fan-out Context
        fan_out_tracker[src].add(dport)
        if tcp.flags == "S":
            q = syn_tracker[dst]; q.append(now)
            while q and (now - q[0]) > SYN_WINDOW_SEC: q.popleft()
            if len(q) >= SYN_THRESHOLD: raise_alert("HEURISTIC_SYN", dst, "TCP", src)
        
        # HTTP Flood Detection (ports 80, 443, 8080)
        if dport in [80, 443, 8080]:
            q = http_tracker[src]; q.append(now)
            while q and (now - q[0]) > HTTP_WINDOW_SEC: q.popleft()
            if len(q) >= HTTP_THRESHOLD: raise_alert("HEURISTIC_HTTP", dst, "HTTP", src)
            
    elif UDP in packet:
        proto = "UDP"
        with metrics_lock: metrics["protocols"]["UDP"] += 1
        udp = packet[UDP]; sport = udp.sport; dport = udp.dport
        with metrics_lock: metrics["dst_ports"][f"UDP/{dport}"] += 1
        # Update Fan-out Context
        fan_out_tracker[src].add(dport)
        q = udp_tracker[dst]; q.append(now)
        while q and (now - q[0]) > UDP_WINDOW_SEC: q.popleft()
        if len(q) >= UDP_THRESHOLD: raise_alert("HEURISTIC_UDP", dst, "UDP", src)
        
    elif ICMP in packet:
        proto = "ICMP"
        with metrics_lock: metrics["protocols"]["ICMP"] += 1
        # Update Fan-out Context (using type as port)
        fan_out_tracker[src].add(packet[ICMP].type)
        q = icmp_tracker[dst]; q.append(now)
        while q and (now - q[0]) > ICMP_WINDOW_SEC: q.popleft()
        if len(q) >= ICMP_THRESHOLD: raise_alert("HEURISTIC_ICMP", dst, "ICMP", src)
    else:
        with metrics_lock: metrics["protocols"]["OTHER"] += 1

    if proto in ["TCP", "UDP"] and sport >= 1024:
        q = portscan_tracker[src][dst]; q.append((dport, now))
        while q and (now - q[0][1]) > PORTSCAN_WINDOW_SEC: q.popleft()
        if len({p for p, _ in q}) >= PORTSCAN_THRESHOLD: raise_alert("HEURISTIC_PORTSCAN", dst, proto, src)

    pkt_data = {"ip": {"src": src, "dst": dst}, "sport": sport, "dport": dport, "proto": proto}
    key = flow_key(pkt_data)
    packet_time = _safe_packet_timestamp(packet)
    _update_detailed_flow(src, dst, sport, dport, proto, pkt_len, packet_time, tcp_flags=tcp_flags, window_size=window_size)
    update_flow(key, pkt_len, tcp_flags=tcp_flags, packet_time=packet_time)

def perform_ml_inference(flow):
    """Runs ML models and drives the system state machine."""
    src_ip = flow.get('src_ip', '')
    dst_ip = flow.get('dst_ip', '')
    dst_port = flow.get('dst_port', 0)
    src_port = flow.get('src_port', 0)
    pkt_cnt = flow.get('packet_count', 0)
    duration = flow.get('duration', 0)

    # Whitelist: common benign CDN IPs and ports (adjust based on your network)
    # This prevents false positives on normal HTTPS traffic
    benign_domains = ['172.217.', '74.208.', '52.85.', '54.192.', '23.63.', '34.209.']
    if any(domain in dst_ip for domain in benign_domains) and dst_port in [443, 80]:
        # This is likely benign CDN/cloud traffic
        return 0.0, 0.0, "Whitelisted CDN traffic", {
            "prediction": "Normal", "confidence": 1.0, "features": {}
        }
    
    # Also whitelist local network traffic (adjust subnet as needed)
    if src_ip.startswith('192.168.') and dst_ip.startswith('192.168.'):
        # Internal traffic - likely benign
        return 0.0, 0.0, "Internal network traffic", {
            "prediction": "Normal", "confidence": 1.0, "features": {}
        }

    if dst_ip in ['255.255.255.255', '0.0.0.0'] or \
       dst_ip.startswith('224.') or dst_ip.startswith('239.'):
        return 0.0, 0.0, "Filtered: broadcast", {
            "prediction": "Normal",
            "confidence": 0.0,
            "features": {},
        }

    if pkt_cnt < 3:
        return 0.0, 0.0, "Filtered: too few packets", {
            "prediction": "Normal",
            "confidence": 0.0,
            "features": {},
        }

    if duration is not None and duration < 0.0001:
        return 0.0, 0.0, "Filtered: zero duration", {
            "prediction": "Normal",
            "confidence": 0.0,
            "features": {},
        }

    flow['fan_in'] = len(fan_in_tracker.get(flow['dst_ip'], set()))
    flow['fan_out'] = len(fan_out_tracker.get(flow['src_ip'], set()))

    feature_dict = _build_features(flow)
    if not feature_dict:
        return 0.0, 0.0, "Insufficient flow data", {
            "prediction": "Normal",
            "confidence": 0.0,
            "threat_type": None,
            "features": {},
        }
    try:
        prediction = detection_service.predict(feature_dict)
        predicted_state = prediction.get("state", "NORMAL")
        threat_score = float(prediction.get("threat_score", 0.0))
        ddos_score = float(prediction.get("ddos_score", 0.0))
        threat_type = prediction.get("threat_type")
        confidence = round(float(prediction.get("confidence", 0.0)) / 100.0, 4)
    except Exception as e:
        print(f"[Sniffer] ML Inference Failure: {e}")
        return 0.0, 0.0, "Inference Error", {
            "prediction": "Normal",
            "confidence": 0.0,
            "threat_type": None,
            "features": feature_dict,
        }

    try:
        duration = max(flow.get("duration", time.time() - flow.get("start_time", time.time())), 0.001)
        display_prediction = threat_type or {
            "NORMAL": "Normal",
            "THREAT": "Threat",
            "DDOS_DETECTED": "DDoS Detected",
            "DDOS_PREDICTED": "DDoS Predicted",
        }.get(predicted_state, "Normal")

        if predicted_state.startswith("DDOS"):
            detection_reason = f"{threat_type or 'DDoS Likely'} ({confidence:.2%})"
        elif predicted_state == "THREAT":
            detection_reason = f"{threat_type or 'Threat Detected'} ({confidence:.2%})"
        else:
            detection_reason = "Normal traffic"

        ACTIVE_FLOWS_DETAIL.append({
            "src_ip":             flow.get("src_ip", "Unknown"),
            "dst_ip":             flow.get("dst_ip", "Unknown"),
            "src_port":           flow.get("src_port", 0),
            "dst_port":           flow.get("dst_port", 0),
            "protocol":           flow.get("protocol", "TCP"),
            "duration":           round(duration, 4),
            "packet_count":       flow.get("packet_count", 0),
            "byte_count":         flow.get("byte_count", 0),
            "features":           feature_dict,
            "threat_type":        threat_type,
            "threat_probability": round(float(threat_score), 4),
            "ddos_probability":   round(float(ddos_score), 4),
            "prediction":         display_prediction,
            "confidence":         confidence,
            "is_ddos":            predicted_state.startswith("DDOS") or ddos_score >= DDOS_THRESHOLD,
            "ddos_label":         display_prediction,
            "detection_reason":   detection_reason or "Normal traffic",
            "timestamp":          time.strftime("%H:%M:%S"),
        })

        # Record to suspicious IP tracker
        if predicted_state in ["THREAT", "DDOS_PREDICTED", "DDOS_DETECTED"]:
            try:
                from app import ip_tracker, explainer
                shap_result = explainer.explain(feature_dict)
                shap_summary = shap_result.get("summary", "")
                ip_tracker.record_suspicious_flow(
                    src_ip=flow.get("src_ip", "Unknown"),
                    alert_type=threat_type or predicted_state,
                    threat_score=threat_score,
                    ddos_score=ddos_score,
                    dst_ip=flow.get("dst_ip"),
                    dst_port=flow.get("dst_port"),
                    protocol=flow.get("protocol"),
                    shap_summary=shap_summary
                )
            except Exception:
                pass  # Never crash the sniffer
    except Exception as detail_e:
        print(f"[Sniffer] Error appending to Active Flows: {detail_e}")

    update_system_state(threat_score, ddos_score, flow, threat_type)

    with engine_state_lock:
        previous_threat = float(ENGINE_STATE.get('threat_score', 0.0))
        previous_ddos = float(ENGINE_STATE.get('ddos_score', 0.0))
        ENGINE_STATE['threat_score'] = max(previous_threat, threat_score)
        ENGINE_STATE['ddos_score'] = max(previous_ddos, ddos_score)

        if predicted_state != "NORMAL" and (
            ddos_score >= previous_ddos or
            threat_score >= previous_threat or
            not ENGINE_STATE.get("threat_type")
        ):
            ENGINE_STATE["threat_type"] = threat_type

    return threat_score, ddos_score, detection_reason, {
        "prediction": display_prediction,
        "confidence": confidence,
        "threat_type": threat_type,
        "features": feature_dict,
    }

def handle_expired_flow(flow):
    global current_state, ddos_active, last_state_log
    try:
        if not ipaddress.ip_address(flow["dst_ip"]) in PROTECTED_SUBNET: pass
    except: pass

    now = time.time()
    # Heuristic Bruteforce Check (Logging Only)
    if flow["duration"] < 1.0 and flow["packet_count"] <= 5:
        key = (flow["src_ip"], flow["dst_ip"], flow["dst_port"])
        q = bruteforce_tracker[key]; q.append(now)
        while q and (now - q[0]) > BRUTE_WINDOW_SEC: q.popleft()
        if len(q) >= BRUTE_THRESHOLD: log_event(f"Potential bruteforce from {flow['src_ip']}", flow['protocol'], "LOW", "HEURISTIC_BRUTEFORCE", flow['dst_ip'])

    # ML Inference
    score, ddos_pred, detection_reason, prediction_meta = perform_ml_inference(flow)

    # NEW: Store flow detail for Live Packet Inspector
    duration = max(flow["duration"], 0.001)
    ACTIVE_FLOWS_DETAIL.append({
        "src_ip": flow["src_ip"],
        "dst_ip": flow["dst_ip"],
        "src_port": flow.get("src_port", 0),
        "dst_port": flow.get("dst_port", 0),
        "protocol": flow["protocol"],
        "duration": round(duration, 4),
        "packet_count": flow["packet_count"],
        "byte_count": flow["byte_count"],
        "features": prediction_meta.get("features", _build_features(flow) or {}),
        "threat_type": prediction_meta.get("threat_type"),
        "threat_probability": round(float(score), 4),
        "ddos_probability": round(float(ddos_pred), 4),
        "prediction": prediction_meta.get("prediction", "Normal"),
        "confidence": prediction_meta.get("confidence", 0.0),
        "is_ddos": ddos_pred >= DDOS_THRESHOLD,
        "ddos_label": prediction_meta.get("prediction", "Normal"),
        "detection_reason": detection_reason or "Normal traffic",
        "timestamp": time.strftime("%H:%M:%S")
    })

    if current_state != "NORMAL" and (now - last_state_log >= LOG_INTERVAL):
        print(f"⚠️ {current_state} ONGOING → dst={flow['dst_ip']}")
        last_state_log = now

def periodic_expirer(run_id):
    """Background thread to handle finished flows and inspect active ones (In-Flight Inference)."""
    while run_id == ENGINE_RUN_ID and not stop_sniffing.is_set():
        # 1. Process finished (expired) flows
        expire_flows()
        expired = _expire_detailed_flows()
        for flow in expired:
            handle_expired_flow(flow)

        # 2. In-Flight Inference: Inspect long-lived active flows
        now = time.time()
        flows_to_analyze = []
        with detailed_flow_lock:
            for flow_state in DETAILED_FLOWS.values():
                flow_age = now - flow_state.get('start_time', now)
                last_analyzed = flow_state.get('last_analyzed_time', 0)

                if flow_age > 2.0 and (now - last_analyzed) > 2.0:
                    flow_state['last_analyzed_time'] = now
                    flows_to_analyze.append(_detail_state_to_flow(flow_state))
                        
        # Execute ML operations safely OUTSIDE the global thread lock
        for f in flows_to_analyze:
            perform_ml_inference(f)
        
        # FIX: Replaced sleeping with an Event wait to avoid runaway Zombie Threads
        stop_sniffing.wait(1.0)

def smart_sleep(duration):
    """Sleeps for duration but checks stop flag every 0.1s"""
    slept = 0
    while slept < duration:
        if stop_sniffing.is_set(): return False
        time.sleep(0.1); slept += 0.1
    return True

def start_sniffing(interface):
    """
    Main Live Capture Entry Point.
    Includes robust interface resolution and error recovery for Windows/Linux.
    """
    print(f"🟢 Gateway capture starting on interface: {interface}")
    try:
        run_id = _next_engine_run_id()
        ENGINE_STATE['running'] = True
        stop_sniffing.clear()
        
        # Unified State Reset
        reset_all_state()
        
        # Start Background Support Threads
        threading.Thread(target=periodic_expirer, args=(run_id,), daemon=True).start()
        threading.Thread(target=normal_state_heartbeat, args=(run_id,), daemon=True).start()

        # Interface Resolution Logic (Scapy Windows Compatibility)
        from scapy.all import IFACES, conf
        iface_obj = interface
        try:
            # Try to resolve friendly name to Scapy device
            iface_obj = IFACES.dev_from_name(interface)
            print(f"📡 Resolved interface '{interface}' to {iface_obj}")
        except Exception:
            print(f"⚠️ Could not resolve '{interface}' using IFACES. Using raw string.")

        print(f"📡 Entering sniff loop. stop_sniffing set? {stop_sniffing.is_set()}")
        
        while run_id == ENGINE_RUN_ID and not stop_sniffing.is_set():
            try:
                # Use a slightly longer timeout to reduce CPU churn
                sniff(
                    iface=iface_obj, 
                    prn=packet_handler, 
                    store=False, 
                    filter="ip", 
                    timeout=2
                )
            except Exception as e:
                if stop_sniffing.is_set():
                    break
                print(f"❌ Scapy Sniff Error: {e}")
                # Wait and retry if not stopped
                if not smart_sleep(2):
                    break
                    
    except Exception as e:
        print(f"🛑 CRITICAL SNIFFER FAILURE: {e}")
    finally:
        ENGINE_STATE['running'] = False
        print("🛑 Live capture stopped")

def replay_pcap(pcap_file):
    """
    Simulation Mode Entry Point.
    Demo-Optimized: Supports looping and speed control.
    """
    global current_state
    run_id = _next_engine_run_id()
    ENGINE_STATE['running'] = True
    ENGINE_STATE['data_source'] = "SIMULATION"
    stop_sniffing.clear()
    
    # 1. Pipeline Reset
    reset_all_state()

    # Start Background Support Threads (CRITICAL FOR IN-FLIGHT ML & EXPIRATION)
    threading.Thread(target=periodic_expirer, args=(run_id,), daemon=True).start()
    threading.Thread(target=normal_state_heartbeat, args=(run_id,), daemon=True).start()

    print(f"🟣 Simulation Started: {pcap_file} (Speed: {SIM_SPEED}x, Loop: {SIM_LOOP})", flush=True)
    try:
        while run_id == ENGINE_RUN_ID and not stop_sniffing.is_set():
            reader = PcapReader(pcap_file)
            last_ts = None
            count = 0
            
            print(f"🔁 Replaying {pcap_file}...")
            
            for packet in reader:
                if stop_sniffing.is_set(): 
                    break
                
                # Progress Logging
                count += 1
                if count % 100 == 0:
                    print(f"▶️ Simulating: Packet #{count}", flush=True)

                # Timing Simulation with SPEED Multiplier
                if hasattr(packet, "time"):
                    ts = float(packet.time)
                    if last_ts is not None and (ts - last_ts) > 0:
                        # Calculate delay based on SIM_SPEED
                        # 0.5x speed = 2x real-time delay
                        delay = (ts - last_ts) / SIM_SPEED
                        # Cap at 1.0s for visual continuity
                        if not smart_sleep(min(delay, 1.0)): break
                    last_ts = ts
                
                # 2. Ingestion
                packet_handler(packet)
                
                # 3. Update Dashboard
                if count % 10 == 0: update_engine_state()

            reader.close()
            # Loop Guard
            if not SIM_LOOP or stop_sniffing.is_set(): 
                break
            print("🏁 End of PCAP. Looping back to start...")
        
        # FINAL FLUSH
        expire_flows()
        expired = _expire_detailed_flows(force=True)
        for flow in expired:
            handle_expired_flow(flow)
            
    except Exception as e: 
        print(f"❌ Simulation Error: {e}")
        
    finally:
        ENGINE_STATE['running'] = False
        ENGINE_STATE['data_source'] = "LIVE"
        print("🟣 Simulation Finished")
