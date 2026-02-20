from collections import defaultdict
import time
import threading

FLOW_TIMEOUT = 2  # seconds (works for PCAP + live)
flow_lock = threading.Lock()

flows = defaultdict(lambda: {
    "start_time": time.time(),
    "last_seen": time.time(),
    "packet_count": 0,
    "byte_count": 0
})

def flow_key(packet):
    ip = packet["ip"]
    return (
        ip["src"],
        ip["dst"],
        packet["sport"],
        packet["dport"],
        packet["proto"]
    )

def update_flow(key, packet_len):
    with flow_lock:
        now = time.time()
        flow = flows[key]

        flow["packet_count"] += 1
        flow["byte_count"] += packet_len
        flow["last_seen"] = now

def expire_flows():
    with flow_lock:
        now = time.time()
        expired = []

        for key, flow in list(flows.items()):
            if now - flow["last_seen"] > FLOW_TIMEOUT:
                duration = flow["last_seen"] - flow["start_time"]

                # allow single-packet flows (needed for SYN flood)
                # still ignore DNS
                if key[2] == 53 or key[3] == 53:
                    del flows[key]
                    continue

                flow_data = {
                    "src_ip": key[0],
                    "dst_ip": key[1],
                    "src_port": key[2],
                    "dst_port": key[3],
                    "protocol": key[4],
                    "duration": max(duration, 0.001),
                    "packet_count": flow["packet_count"],
                    "byte_count": flow["byte_count"]
                }

                if flow_data["packet_count"] >= 3:
                    print(f"🧩 FLOW EXPIRED → {flow_data}")

                expired.append(flow_data)
                del flows[key]

        return expired