import time
import threading
from collections import defaultdict, deque, Counter
from scapy.all import sniff, IP, TCP, UDP, ICMP, rdpcap, Ether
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

syn_tracker = defaultdict(lambda: deque())
udp_tracker = defaultdict(lambda: deque())
icmp_tracker = defaultdict(lambda: deque())
portscan_tracker = defaultdict(lambda: defaultdict(deque))
bruteforce_tracker = defaultdict(lambda: deque())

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
        "protocol": protocol, "severity": severity
    })
    if severity in ["HIGH", "CRITICAL"] and alert_type:
        PENDING_ALERTS.append({
            "alert_type": alert_type, "severity": severity, "message": message,
            "dst_ip": dst_ip, "protocol": protocol,
            "threat_score": 1.0 if severity == "CRITICAL" else 0.8
        })

def raise_alert(alert_type, dst_ip, protocol=None):
    global current_state, ddos_active, last_alert_time
    now = time.time()
    last_alert_time = now
    
    if alert_type == "PORTSCAN" and protocol == "UDP": alert_type = "UDP_FLOOD"

    key = (alert_type, dst_ip)
    q = alert_history[key]; q.append(now)
    while q and (now - q[0]) > ALERT_ESCALATION_WINDOW: q.popleft()

    log_event(f"{alert_type} targeting {dst_ip}", protocol or "TCP", "HIGH", alert_type, dst_ip)

    if current_state == "NORMAL":
        print(f"⚠️ THREAT DETECTED → type={alert_type} dst={dst_ip}")
        current_state = "THREAT"
        update_engine_state()
        return

    if current_state == "THREAT" and len(q) >= DDOS_CONFIRM_COUNT:
        if not ddos_active:
            print(f"🔥 DDOS ATTACK CONFIRMED → type={alert_type} dst={dst_ip}")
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
            if len(q) >= SYN_THRESHOLD: raise_alert("SYN", dst, "TCP")
            
    elif UDP in packet:
        proto = "UDP"; metrics["protocols"]["UDP"] += 1
        udp = packet[UDP]; sport = udp.sport; dport = udp.dport
        metrics["dst_ports"][f"UDP/{dport}"] += 1
        q = udp_tracker[dst]; q.append(now)
        while q and (now - q[0]) > UDP_WINDOW_SEC: q.popleft()
        if len(q) >= UDP_THRESHOLD: raise_alert("UDP", dst, "UDP")
        
    elif ICMP in packet:
        proto = "ICMP"; metrics["protocols"]["ICMP"] += 1
        q = icmp_tracker[dst]; q.append(now)
        while q and (now - q[0]) > ICMP_WINDOW_SEC: q.popleft()
        if len(q) >= ICMP_THRESHOLD: raise_alert("ICMP", dst, "ICMP")
    else:
        metrics["protocols"]["OTHER"] += 1

    if proto in ["TCP", "UDP"] and sport >= 1024:
        q = portscan_tracker[src][dst]; q.append((dport, now))
        while q and (now - q[0][1]) > PORTSCAN_WINDOW_SEC: q.popleft()
        if len({p for p, _ in q}) >= PORTSCAN_THRESHOLD: raise_alert("PORTSCAN", dst, proto)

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
    if score >= 0.7: raise_alert("ML_THREAT", flow["dst_ip"])

    update_aggregate(flow)
    is_ddos, _ = is_ddos_by_flow_count(flow["dst_ip"])
    if is_ddos: raise_alert("VOLUMETRIC", flow["dst_ip"])

    if current_state == "DDOS":
        if predict_ddos(flow) != 1:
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
        packets = rdpcap(pcap_file)
        with open("debug.log", "a") as f: f.write(f"Loaded {len(packets)} packets\n")
        print(f"🟣 Loaded {len(packets)} packets. Starting replay loop...", flush=True)
        
        last_ts = None
        count = 0
        for packet in packets:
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
            
    except Exception as e: 
        print(f"❌ Error reading PCAP: {e}")
        with open("debug.log", "a") as f: f.write(f"Error: {e}\n")
        
    ENGINE_STATE['running'] = False
    print("🟣 PCAP replay finished")