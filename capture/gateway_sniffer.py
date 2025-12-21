import time
from scapy.all import sniff, IP, TCP, UDP, rdpcap

from flow_engine.flow_builder import flow_key, update_flow, expire_flows
from flow_engine.aggregator import (
    update_aggregate,
    is_ddos_by_flow_count
)
from inference.threat_inference import predict_threat
from inference.ddos_inference import predict_ddos

last_print_time = 0
PRINT_INTERVAL = 0.5  # seconds


# =========================
# GLOBAL STATE
# =========================
ddos_active = False

# Threat latching (IMPORTANT)
THREAT_HOLD_TIME = 3.0   # seconds
last_threat_time = 0.0


# =========================
# PACKET HANDLER
# =========================
def packet_handler(packet):
    if IP not in packet:
        return

    # -------------------------
    # Extract packet info
    # -------------------------
    if TCP in packet:
        proto = "TCP"
        sport = packet[TCP].sport
        dport = packet[TCP].dport
    elif UDP in packet:
        proto = "UDP"
        sport = packet[UDP].sport
        dport = packet[UDP].dport
    else:
        return

    pkt_data = {
        "ip": {
            "src": packet[IP].src,
            "dst": packet[IP].dst
        },
        "sport": sport,
        "dport": dport,
        "proto": proto
    }

    # -------------------------
    # Update flow
    # -------------------------
    key = flow_key(pkt_data)
    update_flow(key, len(packet))

    # -------------------------
    # Handle expired flows
    # -------------------------
    expired = expire_flows()
    for flow in expired:
        handle_expired_flow(flow)


# =========================
# FLOW PROCESSING LOGIC
# =========================
def handle_expired_flow(flow):
    global ddos_active, last_threat_time, last_print_time

    now = time.time()
    if now - last_print_time > PRINT_INTERVAL:
        print(...)
        last_print_time = now
    # Stage 1: threat score (informational)
    threat_score = predict_threat(flow, return_score=True)

    # Aggregate by DESTINATION IP (gateway logic)
    update_aggregate(flow)
    is_threat, agg = is_ddos_by_flow_count(flow["dst_ip"])

    # -------- THREAT LATCHING --------
    if is_threat:
        last_threat_time = now

    threat_active = (now - last_threat_time) <= THREAT_HOLD_TIME

    # -------- FINAL DECISION --------
    if threat_active:
        # Threat detected → predict DDoS
        ddos = predict_ddos(flow)

        # 🔥 FINAL CONFIRMATION LOGIC
        # ML OR sustained high flow rate
        if ddos == 1 or agg["flow_count"] >= 50:
            if not ddos_active:
                print("🔥🔥🔥 DDOS ATTACK STARTED 🔥🔥🔥")
                ddos_active = True

            print(
                f"🔥 DDOS → dst={flow['dst_ip']} "
                f"(flows={agg['flow_count']}, window={agg['window']}s)"
            )
        else:
            print(
                f"⚠️ POTENTIAL DDOS TRAFFIC → dst={flow['dst_ip']} "
                f"(flows={agg['flow_count']})"
            )

    else:
        # Normal traffic
        if ddos_active:
            print("✅✅ DDOS ATTACK ENDED ✅✅")
            ddos_active = False

        print(
            f"✅ NORMAL → dst={flow['dst_ip']} "
            f"(score={threat_score:.2f}, flows={agg['flow_count']})"
        )

# =========================
# LIVE CAPTURE
# =========================
def start_sniffing(interface):
    print(f"🟢 Gateway capture started on interface: {interface}")
    sniff(iface=interface, prn=packet_handler, store=False)


# =========================
# PCAP REPLAY
# =========================
def replay_pcap(pcap_file, speed=1.0):
    print(f"🟣 PCAP replay started: {pcap_file}")

    packets = rdpcap(pcap_file)
    last_ts = None

    for packet in packets:
        if hasattr(packet, "time"):
            ts = float(packet.time)

            if last_ts is not None:
                delay = (ts - last_ts) / speed
                if delay > 0:
                    time.sleep(delay)

            last_ts = ts

        packet_handler(packet)

    print("🟣 PCAP replay finished")