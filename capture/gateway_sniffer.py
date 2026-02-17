import time
import threading
from collections import defaultdict, deque, Counter
from scapy.all import sniff, IP, TCP, UDP, ICMP, rdpcap, Ether, PcapReader
from flow_engine.flow_builder import flow_key, update_flow, expire_flows, flows
from flow_engine.aggregator import update_aggregate, is_ddos_by_flow_count, reset_aggregates
from inference.threat_inference import predict_threat
from inference.ddos_inference import predict_ddos
import ipaddress

# =========================
# INTEGRATION EXPORTS
# =========================
ENGINE_STATE = {
    "current_state": "NORMAL",
    "running": False,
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

# =========================
# CONFIG
# =========================
SYN_WINDOW_SEC = 1.0; SYN_THRESHOLD = 50
UDP_WINDOW_SEC = 1.0; UDP_THRESHOLD = 200
ICMP_WINDOW_SEC = 1.0; ICMP_THRESHOLD = 200
PORTSCAN_WINDOW_SEC = 5.0; PORTSCAN_THRESHOLD = 20
BRUTE_WINDOW_SEC = 10.0; BRUTE_THRESHOLD = 10
HTTP_WINDOW_SEC = 1.0; HTTP_THRESHOLD = 100  # NEW: HTTP Flood threshold

syn_tracker = defaultdict(lambda: deque())
udp_tracker = defaultdict(lambda: deque())
icmp_tracker = defaultdict(lambda: deque())
portscan_tracker = defaultdict(lambda: defaultdict(deque))
bruteforce_tracker = defaultdict(lambda: deque())
http_tracker = defaultdict(lambda: deque())  # NEW: HTTP Flood tracker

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
ddos_active = False
last_state_log = 0.0
last_metrics_reset = time.time()
last_alert_time = 0.0
RESET_TIMEOUT = 10.0 # Seconds before returning to NORMAL
ALERT_ESCALATION_WINDOW = 3.0
DDOS_CONFIRM_COUNT = 3
alert_history = defaultdict(lambda: deque())

def update_engine_state():
    global current_state, metrics, last_metrics_reset
    
    ENGINE_STATE["current_state"] = current_state
    ENGINE_STATE["total_packets"] = metrics["packets"]
    ENGINE_STATE["total_bytes"] = metrics["bytes"]
    ENGINE_STATE["active_flows"] = len(flows)
    ENGINE_STATE["protocol_distribution"] = dict(metrics["protocols"])
    
    ENGINE_STATE["top_sources"] = dict(metrics["src_ips"].most_common(5))
    ENGINE_STATE["target_ports"] = dict(metrics["dst_ports"].most_common(5))
    ENGINE_STATE["packet_sizes"] = dict(metrics["sizes"])
    ENGINE_STATE["last_update"] = time.time()
    
    # Reset per-second counters
    now = time.time()
    if now - last_metrics_reset >= 1.0:
        metrics["src_ips"].clear()
        metrics["dst_ports"].clear()
        metrics["sizes"] = {"small": 0, "medium": 0, "large": 0}
        last_metrics_reset = now

def log_event(message, protocol="N/A", severity="INFO", alert_type=None, dst_ip=None):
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
            "threat_score": 1.0 if severity == "CRITICAL" else 0.8
        })

def raise_alert(alert_type, dst_ip, protocol=None, src_ip=None):
    global current_state, ddos_active, last_alert_time
    now = time.time()
    last_alert_time = now
    
    if alert_type == "PORTSCAN" and protocol == "UDP": alert_type = "UDP_FLOOD"
    
    # NEW: Update IP reputation
    if src_ip:
        rep_level = update_ip_reputation(src_ip, alert_type)
    
    # NEW: Check for multi-vector attack
    is_multi = check_multi_vector(dst_ip, alert_type)
    if is_multi and alert_type != "MULTI_VECTOR":
        raise_alert("MULTI_VECTOR", dst_ip, "MULTI", src_ip)
    
    # NEW: Calculate severity
    severity = calculate_severity(alert_type, src_ip or "0.0.0.0")
    
    # NEW: Apply simulated mitigation
    if src_ip:
        apply_simulated_mitigation(src_ip, severity, alert_type)

    key = (alert_type, dst_ip)
    q = alert_history[key]; q.append(now)
    while q and (now - q[0]) > ALERT_ESCALATION_WINDOW: q.popleft()

    log_event(f"{alert_type} targeting {dst_ip}", protocol or "TCP", severity, alert_type, dst_ip)

    if current_state == "NORMAL":
        print(f"⚠️ THREAT DETECTED → type={alert_type} dst={dst_ip} severity={severity}")
        # NEW: Record incident start
        INCIDENT_TIMELINE["start_time"] = time.strftime("%H:%M:%S")
        INCIDENT_TIMELINE["escalation_time"] = None
        INCIDENT_TIMELINE["recovery_time"] = None
        INCIDENT_TIMELINE["current_incident_type"] = alert_type
        current_state = "THREAT"
        update_engine_state()
        return

    if current_state == "THREAT" and len(q) >= DDOS_CONFIRM_COUNT:
        if not ddos_active:
            print(f"🔥 DDOS ATTACK CONFIRMED → type={alert_type} dst={dst_ip}")
            # NEW: Record escalation point
            INCIDENT_TIMELINE["escalation_time"] = time.strftime("%H:%M:%S")
            INCIDENT_TIMELINE["current_incident_type"] = "DDOS"
            ddos_active = True
            current_state = "DDOS"
            update_engine_state()
            log_event(f"DDoS Attack Confirmed: {alert_type}", protocol or "TCP", "CRITICAL", "DDOS", dst_ip)

def normal_state_heartbeat():
    global current_state, previous_state, ddos_active
    while not stop_sniffing.is_set():
        # Auto-Reset Logic
        if current_state != "NORMAL" and (time.time() - last_alert_time > RESET_TIMEOUT):
            print("✅ Auto-resetting state to NORMAL")
            # NEW: Record recovery time and archive incident
            INCIDENT_TIMELINE["recovery_time"] = time.strftime("%H:%M:%S")
            INCIDENT_TIMELINE["history"].append({
                "start_time": INCIDENT_TIMELINE["start_time"],
                "escalation_time": INCIDENT_TIMELINE["escalation_time"],
                "recovery_time": INCIDENT_TIMELINE["recovery_time"],
                "incident_type": INCIDENT_TIMELINE["current_incident_type"]
            })
            current_state = "NORMAL"
            ddos_active = False
            
        update_engine_state() 
        if current_state == "NORMAL" and previous_state != "NORMAL":
            print("✅ STATE: NORMAL")
            log_event("Network returned to normal", "SYS", "INFO")
        previous_state = current_state
        time.sleep(1)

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
    metrics["packets"] += 1
    metrics["bytes"] += pkt_len
    
    src = packet[IP].src
    metrics["src_ips"][src] += 1
    
    if pkt_len < 64: metrics["sizes"]["small"] += 1
    elif pkt_len < 1000: metrics["sizes"]["medium"] += 1
    else: metrics["sizes"]["large"] += 1

    now = time.time()
    dst = packet[IP].dst
    proto = "OTHER"; sport = 0; dport = 0

    if TCP in packet:
        proto = "TCP"; metrics["protocols"]["TCP"] += 1
        tcp = packet[TCP]; sport = tcp.sport; dport = tcp.dport
        metrics["dst_ports"][f"TCP/{dport}"] += 1
        if tcp.flags == "S":
            q = syn_tracker[dst]; q.append(now)
            while q and (now - q[0]) > SYN_WINDOW_SEC: q.popleft()
            if len(q) >= SYN_THRESHOLD: raise_alert("SYN", dst, "TCP", src)
        
        # NEW: HTTP Flood Detection (ports 80, 443, 8080)
        if dport in [80, 443, 8080]:
            q = http_tracker[src]; q.append(now)
            while q and (now - q[0]) > HTTP_WINDOW_SEC: q.popleft()
            if len(q) >= HTTP_THRESHOLD: raise_alert("HTTP_FLOOD", dst, "HTTP", src)
            
    elif UDP in packet:
        proto = "UDP"; metrics["protocols"]["UDP"] += 1
        udp = packet[UDP]; sport = udp.sport; dport = udp.dport
        metrics["dst_ports"][f"UDP/{dport}"] += 1
        q = udp_tracker[dst]; q.append(now)
        while q and (now - q[0]) > UDP_WINDOW_SEC: q.popleft()
        if len(q) >= UDP_THRESHOLD: raise_alert("UDP", dst, "UDP", src)
        
    elif ICMP in packet:
        proto = "ICMP"; metrics["protocols"]["ICMP"] += 1
        q = icmp_tracker[dst]; q.append(now)
        while q and (now - q[0]) > ICMP_WINDOW_SEC: q.popleft()
        if len(q) >= ICMP_THRESHOLD: raise_alert("ICMP", dst, "ICMP", src)
    else:
        metrics["protocols"]["OTHER"] += 1

    if proto in ["TCP", "UDP"] and sport >= 1024:
        q = portscan_tracker[src][dst]; q.append((dport, now))
        while q and (now - q[0][1]) > PORTSCAN_WINDOW_SEC: q.popleft()
        if len({p for p, _ in q}) >= PORTSCAN_THRESHOLD: raise_alert("PORTSCAN", dst, proto, src)

    pkt_data = {"ip": {"src": src, "dst": dst}, "sport": sport, "dport": dport, "proto": proto}
    key = flow_key(pkt_data)
    update_flow(key, pkt_len)

    if metrics["packets"] % 100 == 0:
        expired = expire_flows()
        for flow in expired: handle_expired_flow(flow)

def handle_expired_flow(flow):
    global current_state, ddos_active, last_state_log
    try:
        if not ipaddress.ip_address(flow["dst_ip"]) in PROTECTED_SUBNET: pass
    except: pass

    now = time.time()
    if flow["duration"] < 1.0 and flow["packet_count"] <= 5:
        key = (flow["src_ip"], flow["dst_ip"], flow["dst_port"])
        q = bruteforce_tracker[key]; q.append(now)
        while q and (now - q[0]) > BRUTE_WINDOW_SEC: q.popleft()
        if len(q) >= BRUTE_THRESHOLD: raise_alert("BRUTEFORCE", flow["dst_ip"])

    score = predict_threat(flow, return_score=True)
    ddos_pred = predict_ddos(flow)
    detection_reason = None
    if score >= 0.7:
        raise_alert("ML_THREAT", flow["dst_ip"])
        detection_reason = f"ML Threat (score={score:.3f})"

    update_aggregate(flow)
    is_ddos_flag, _ = is_ddos_by_flow_count(flow["dst_ip"])
    if is_ddos_flag:
        raise_alert("VOLUMETRIC", flow["dst_ip"])
        detection_reason = (detection_reason or "") + " | Volumetric DDoS"

    # NEW: Store flow detail for Live Packet Inspector
    duration = flow["duration"]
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
            "protocol_tcp": 1 if flow["protocol"] == "TCP" else 0
        },
        "threat_probability": round(float(score), 4),
        "ddos_probability": round(float(ddos_pred), 4),
        "detection_reason": detection_reason or "Normal traffic",
        "timestamp": time.strftime("%H:%M:%S")
    })

    if current_state == "DDOS":
        if ddos_pred != 1:
            current_state = "THREAT"; ddos_active = False; update_engine_state()

    if current_state != "NORMAL" and (now - last_state_log >= LOG_INTERVAL):
        print(f"⚠️ {current_state} ONGOING → dst={flow['dst_ip']}")
        last_state_log = now

def periodic_expirer():
    while not stop_sniffing.is_set():
        expired = expire_flows()
        for flow in expired: handle_expired_flow(flow)
        time.sleep(1)

def smart_sleep(duration):
    """Sleeps for duration but checks stop flag every 0.1s"""
    slept = 0
    while slept < duration:
        if stop_sniffing.is_set(): return False
        time.sleep(0.1); slept += 0.1
    return True

def start_sniffing(interface):
    print(f"🟢 Gateway capture started on interface: {interface}")
    ENGINE_STATE['running'] = True; stop_sniffing.clear()
    metrics["packets"] = 0; metrics["bytes"] = 0; metrics["protocols"].clear()
    metrics["src_ips"].clear(); metrics["dst_ports"].clear()
    
    threading.Thread(target=periodic_expirer, daemon=True).start()
    threading.Thread(target=normal_state_heartbeat, daemon=True).start()

    while not stop_sniffing.is_set():
        try: sniff(iface=interface, prn=packet_handler, store=False, filter="ip", timeout=1)
        except: smart_sleep(1)
        
    ENGINE_STATE['running'] = False
    print("🛑 Live capture stopped")

def replay_pcap(pcap_file):
    global current_state, ddos_active
    ENGINE_STATE['running'] = True; stop_sniffing.clear()
    
    metrics["packets"] = 0; metrics["bytes"] = 0; metrics["protocols"].clear()
    metrics["src_ips"].clear(); metrics["dst_ports"].clear()
    flows.clear(); reset_aggregates(); alert_history.clear(); EVENT_LOG.clear()
    current_state = "NORMAL"; ddos_active = False; update_engine_state()

    print(f"🟣 PCAP replay started: {pcap_file}", flush=True)
    with open("debug.log", "a") as f: f.write(f"Replay started: {pcap_file}\n")
    try:
        # Use PcapReader for incremental reading — stop works instantly
        reader = PcapReader(pcap_file)
        print(f"🟣 Streaming packets from file. Starting replay loop...", flush=True)
        
        last_ts = None
        count = 0
        for packet in reader:
            if stop_sniffing.is_set(): 
                print("🛑 Manual Stop")
                with open("debug.log", "a") as f: f.write("Manual Stop\n")
                break
            
            # Print every 50 packets to PROVE it's running
            count += 1
            if count == 1 or count % 50 == 0:
                print(f"▶️ Replaying packet #{count}", flush=True)
                with open("debug.log", "a") as f: f.write(f"Packet {count}\n")

            if hasattr(packet, "time"):
                ts = float(packet.time)
                if last_ts is not None and (ts - last_ts) > 0:
                    if not smart_sleep(min(ts - last_ts, 2.0)): break
                last_ts = ts
            packet_handler(packet)
            
            # Force update more often
            if metrics["packets"] % 10 == 0: update_engine_state()

        reader.close()
            
    except Exception as e: 
        print(f"❌ Error reading PCAP: {e}")
        with open("debug.log", "a") as f: f.write(f"Error: {e}\n")
        
    ENGINE_STATE['running'] = False
    print("🟣 PCAP replay finished")