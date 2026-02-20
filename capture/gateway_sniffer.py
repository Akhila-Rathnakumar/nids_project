import time
import threading
import os
from collections import defaultdict, deque, Counter
from scapy.all import sniff, IP, TCP, UDP, ICMP, rdpcap, Ether, PcapReader
from flow_engine.flow_builder import flow_key, update_flow, expire_flows, flows, flow_lock
from flow_engine.aggregator import update_aggregate, is_ddos_by_flow_count, reset_aggregates
from inference.threat_inference import predict_threat, THREAT_THRESHOLD
from inference.ddos_inference import predict_ddos, DDOS_THRESHOLD
from utils.email_service import email_alerts
import ipaddress

# =========================
# INTEGRATION EXPORTS
# =========================
ENGINE_STATE = {
    "current_state": "NORMAL",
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

# NEW: Live Packet Inspector — stores last N flows with ML scores
ACTIVE_FLOWS_DETAIL = deque(maxlen=50)

# NEW: Incident Timeline — tracks alert lifecycle
INCIDENT_TIMELINE = {
    "start_time": None,
    "escalation_time": None,
    "recovery_time": None,
    "current_incident_type": None,
    "history": deque(maxlen=10)  # last 10 incidents
}

def reset_all_state():
    """Centralized state reset for both Live and Simulation modes"""
    global current_state, last_alert_time, last_metrics_reset
    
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
        
    reset_aggregates()
    EVENT_LOG.clear()
    PENDING_ALERTS.clear()
    
    INCIDENT_TIMELINE["start_time"] = None
    INCIDENT_TIMELINE["escalation_time"] = None
    INCIDENT_TIMELINE["recovery_time"] = None
    INCIDENT_TIMELINE["current_incident_type"] = None
    
    current_state = "NORMAL"
    last_alert_time = 0.0
    last_metrics_reset = time.time()
    
    with engine_state_lock:
        ENGINE_STATE["threat_score"] = 0.0
        ENGINE_STATE["ddos_score"] = 0.0
        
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
RESET_TIMEOUT = 10.0 # Seconds before returning to NORMAL

# Load Scientific Thresholds
import json
CONFIG_PATH = "models/thresholds.json"
if os.path.exists(CONFIG_PATH):
    with open(CONFIG_PATH, 'r') as f:
        config = json.load(f)
        THREAT_THR = config.get("threat_threshold", 0.75)
        DDOS_THR = config.get("ddos_threshold", 0.80)
else:
    THREAT_THR, DDOS_THR = 0.75, 0.80

def update_system_state(threat_prob, ddos_prob, flow_context):
    """
    STRICT ML-DRIVEN STATE MACHINE.
    State is a pure function of Specialist Model Probabilities.
    """
    global current_state, last_alert_time
    now = time.time()
    
    dst_ip = flow_context.get("dst_ip", "Unknown")
    proto = flow_context.get("protocol", "TCP")
    src_ip = flow_context.get("src_ip", "Unknown")
    
    # Identify Source for Logging
    source_prefix = "[LIVE]" if ENGINE_STATE.get("running") and not flows.get("is_sim") else "[SIMULATION]"

    # 1. VERDICT: High Confidence DDoS
    if ddos_prob >= DDOS_THR:
        last_alert_time = now
        if current_state != "DDOS":
            print(f"🔥 {source_prefix} VERDICT: {current_state} -> DDOS (P={ddos_prob:.2f}, THR={DDOS_THR})")
            INCIDENT_TIMELINE["escalation_time"] = time.strftime("%H:%M:%S")
            INCIDENT_TIMELINE["current_incident_type"] = "DDOS"
            current_state = "DDOS"
            log_event(f"ML VERDICT: DDoS on {dst_ip}", proto, "CRITICAL", "ML_DDOS", dst_ip, 1.0, ddos_prob)
            update_engine_state()
            update_ip_reputation(src_ip, "ML_DDOS")
            apply_simulated_mitigation(src_ip, "CRITICAL", "ML_DDOS")
            
            # TRIGGER EMAIL ALERT
            email_alerts.send_alert("DDoS Attack Confirmed", "CRITICAL", src_ip, f"High-confidence DDoS detected targeting {dst_ip} via {proto}. Probability: {ddos_prob:.4f}")
            
        return "DDOS"

    # 2. VERDICT: General Threat Detected
    if threat_prob >= THREAT_THR:
        last_alert_time = now
        if current_state == "NORMAL":
            print(f"⚠️ {source_prefix} VERDICT: NORMAL -> THREAT (P={threat_prob:.2f}, THR={THREAT_THR})")
            INCIDENT_TIMELINE["start_time"] = time.strftime("%H:%M:%S")
            INCIDENT_TIMELINE["recovery_time"] = None
            INCIDENT_TIMELINE["current_incident_type"] = "THREAT"
            current_state = "THREAT"
            log_event(f"ML VERDICT: Threat on {dst_ip}", proto, "HIGH", "ML_THREAT", dst_ip, threat_prob, 0.0)
            update_engine_state()
            update_ip_reputation(src_ip, "ML_THREAT")
            apply_simulated_mitigation(src_ip, "HIGH", "ML_THREAT")
            
            # TRIGGER EMAIL ALERT
            email_alerts.send_alert("Intrusion Threat Detected", "HIGH", src_ip, f"Specialist threat model identified a high-risk flow targeting {dst_ip}. Probability: {threat_prob:.4f}")
            
        return "THREAT"

    return current_state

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

def normal_state_heartbeat():
    global current_state, previous_state
    while not stop_sniffing.is_set():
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

        # Organically decay Threat and DDoS scores so the dashboard graph returns to 0
        if current_state == "NORMAL":
            with engine_state_lock:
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

    if TCP in packet:
        proto = "TCP"
        with metrics_lock: metrics["protocols"]["TCP"] += 1
        tcp = packet[TCP]; sport = tcp.sport; dport = tcp.dport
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
    update_flow(key, pkt_len)

def perform_ml_inference(flow):
    """Runs ML models and drives the system state machine."""
    # Inject Contextual Features
    flow['fan_in'] = len(fan_in_tracker.get(flow['dst_ip'], set()))
    flow['fan_out'] = len(fan_out_tracker.get(flow['src_ip'], set()))
    
    try:
        # Unified Inference Call
        threat_score, reason = predict_threat(flow, return_score=True)
        ddos_score = predict_ddos(flow)
    except Exception as e:
        print(f"❌ ML Inference Failure: {e}")
        return 0.0, 0.0, "Inference Error"

    try:
        duration = max(flow.get("duration", time.time() - flow.get("start_time", time.time())), 0.001)
        
        detection_reason = reason
        if ddos_score >= DDOS_THRESHOLD:
            detection_reason = f"ML DDoS ({ddos_score:.2f})"
        elif threat_score >= THREAT_THRESHOLD:
            detection_reason = f"ML Threat ({threat_score:.2f} | {reason})"

        # Re-enable Volumetric Override during Inference for massive isolated-flow SYN floods
        is_ddos_flag, agg = is_ddos_by_flow_count(flow.get("dst_ip", ""))
        
        apply_override = False
        if ENGINE_STATE.get("data_source") == "SIMULATION" and is_ddos_flag:
            apply_override = True
        elif ENGINE_STATE.get("data_source") == "LIVE" and agg.get("flow_count", 0) >= 150:
            apply_override = True
            
        if apply_override:
            ddos_score = max(ddos_score, 0.99)
            detection_reason = f"ML DDoS ({ddos_score:.2f}) | Volumetric Overload"
            
        ACTIVE_FLOWS_DETAIL.append({
            "src_ip": flow.get("src_ip", "Unknown"),
            "dst_ip": flow.get("dst_ip", "Unknown"),
            "src_port": flow.get("src_port", 0),
            "dst_port": flow.get("dst_port", 0),
            "protocol": flow.get("protocol", "TCP"),
            "duration": round(duration, 4),
            "packet_count": flow.get("packet_count", 0),
            "byte_count": flow.get("byte_count", 0),
            "threat_probability": round(float(threat_score), 4),
            "ddos_probability": round(float(ddos_score), 4),
            "detection_reason": detection_reason or "Normal traffic",
            "timestamp": time.strftime("%H:%M:%S")
        })
    except Exception as detail_e:
        print(f"⚠️ Error appending to Active Flows: {detail_e}")

    # Drive global state transition (Ensure it triggers if Volumetric overrode the score)
    update_system_state(threat_score, ddos_score, flow)
    
    # Update display metrics (Use MAX so normal flows don't instantly erase peak warnings)
    with engine_state_lock:
        ENGINE_STATE['threat_score'] = max(ENGINE_STATE.get('threat_score', 0.0), threat_score)
        ENGINE_STATE['ddos_score'] = max(ENGINE_STATE.get('ddos_score', 0.0), ddos_score)

    return threat_score, ddos_score, detection_reason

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
    score, ddos_pred, detection_reason = perform_ml_inference(flow)

    # Volumetric Aggregation (Only on expiration to avoid double counting)
    update_aggregate(flow)
    is_ddos_flag, agg = is_ddos_by_flow_count(flow["dst_ip"])
    
    apply_override = False
    if ENGINE_STATE.get("data_source") == "SIMULATION" and is_ddos_flag:
        apply_override = True
    elif ENGINE_STATE.get("data_source") == "LIVE" and agg.get("flow_count", 0) >= 150:
        apply_override = True
        
    if apply_override:
        detection_reason = (detection_reason or "") + " | Volumetric High"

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
        "features": {
            "duration": round(duration, 4),
            "packet_rate": round(flow["packet_count"] / duration, 2),
            "byte_rate": round(flow["byte_count"] / duration, 2),
            "protocol_tcp": 1 if flow["protocol"] == "TCP" else 0,
            "fan_in": flow.get('fan_in', 1),
            "fan_out": flow.get('fan_out', 1),
            "payload_ratio": round(flow["byte_count"] / max(flow["packet_count"] * 40, 1), 4)
        },
        "threat_probability": round(float(score), 4),
        "ddos_probability": round(float(ddos_pred), 4),
        "detection_reason": detection_reason or "Normal traffic",
        "timestamp": time.strftime("%H:%M:%S")
    })

    if current_state != "NORMAL" and (now - last_state_log >= LOG_INTERVAL):
        print(f"⚠️ {current_state} ONGOING → dst={flow['dst_ip']}")
        last_state_log = now

def periodic_expirer():
    """Background thread to handle finished flows and inspect active ones (In-Flight Inference)."""
    while not stop_sniffing.is_set():
        # 1. Process finished (expired) flows
        expired = expire_flows()
        for flow in expired: handle_expired_flow(flow)
        
        # 2. In-Flight Inference: Inspect long-lived active flows
        now = time.time()
        flows_to_analyze = []
        with flow_lock:
            active_keys = list(flows.keys())
            for key in active_keys:
                flow = flows.get(key)
                if flow:
                    flow_age = now - flow.get('start_time', now)
                    last_analyzed = flow.get('last_analyzed_time', 0)
                    
                    if flow_age > 2.0 and (now - last_analyzed) > 2.0:
                        # Flow has been open for 2s+ and not analyzed in 2s
                        flow['last_analyzed_time'] = now  # Mark it so we don't spam inference
                        # Create a copy to pass to inference to keep critical section short
                        flow_copy = flow.copy()
                        # Add key info to flow_copy for context (needed by update_system_state)
                        flow_copy.update({
                            "src_ip": key[0], "dst_ip": key[1],
                            "src_port": key[2], "dst_port": key[3],
                            "protocol": key[4]
                        })
                        flows_to_analyze.append(flow_copy)
                        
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
        ENGINE_STATE['running'] = True
        stop_sniffing.clear()
        
        # Unified State Reset
        reset_all_state()
        
        # Start Background Support Threads
        threading.Thread(target=periodic_expirer, daemon=True).start()
        threading.Thread(target=normal_state_heartbeat, daemon=True).start()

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
        
        while not stop_sniffing.is_set():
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
    ENGINE_STATE['running'] = True
    ENGINE_STATE['data_source'] = "SIMULATION"
    stop_sniffing.clear()
    
    # 1. Pipeline Reset
    reset_all_state()

    # Start Background Support Threads (CRITICAL FOR IN-FLIGHT ML & EXPIRATION)
    threading.Thread(target=periodic_expirer, daemon=True).start()
    threading.Thread(target=normal_state_heartbeat, daemon=True).start()

    print(f"🟣 Simulation Started: {pcap_file} (Speed: {SIM_SPEED}x, Loop: {SIM_LOOP})", flush=True)
    try:
        while not stop_sniffing.is_set():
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
        expired = expire_flows()
        for flow in expired: handle_expired_flow(flow)
            
    except Exception as e: 
        print(f"❌ Simulation Error: {e}")
        
    finally:
        ENGINE_STATE['running'] = False
        ENGINE_STATE['data_source'] = "LIVE"
        print("🟣 Simulation Finished")