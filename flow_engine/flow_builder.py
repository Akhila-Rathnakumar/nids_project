from collections import defaultdict
import time

FLOW_TIMEOUT = 2  # seconds (works for PCAP + live)

flows = defaultdict(lambda: {
    "start_time": time.time(),
    "last_seen": time.time(),
    "packet_count": 0,
    "byte_count": 0
})

def flow_key(packet):
    """Safely create flow key from packet dict"""
    try:
        ip = packet["ip"]
        return (
            ip["src"],
            ip["dst"],
            packet["sport"],
            packet["dport"],
            packet["proto"]
        )
    except (KeyError, TypeError):
        # Invalid packet structure — skip
        return None

def update_flow(key, packet_len):
    """Update flow stats safely"""
    if key is None:
        return
    
    now = time.time()
    flow = flows[key]

    flow["packet_count"] += 1
    flow["byte_count"] += packet_len
    flow["last_seen"] = now

def expire_flows():
    """Expire old flows and return them safely"""
    now = time.time()
    expired = []

    for key, flow in list(flows.items()):
        if now - flow["last_seen"] > FLOW_TIMEOUT:
            duration = flow["last_seen"] - flow["start_time"]

            # Skip DNS (port 53) — usually noise
            if key and (key[2] == 53 or key[3] == 53):
                del flows[key]
                continue

            # Build safe flow data
            try:
                flow_data = {
                    "src_ip": key[0] if key else "unknown",
                    "dst_ip": key[1] if key else "unknown",
                    "src_port": key[2] if key else 0,
                    "dst_port": key[3] if key else 0,
                    "protocol": key[4] if key else "UNKNOWN",
                    "duration": max(duration, 0.001),
                    "packet_count": flow["packet_count"],
                    "byte_count": flow["byte_count"]
                }

                print(f"🧩 FLOW EXPIRED → {flow_data}")
                expired.append(flow_data)
            except Exception as e:
                print(f"Error building expired flow: {e}")

            del flows[key]

    return expired