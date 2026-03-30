from collections import defaultdict
import math
import time
import threading

FLOW_TIMEOUT = 2  # seconds (works for PCAP + live)
flow_lock = threading.Lock()

flows = defaultdict(lambda: {
    "start_time": time.time(),
    "last_seen": time.time(),
    "packet_count": 0,
    "byte_count": 0,
    "packet_length_min": 0,
    "packet_length_max": 0,
    "syn_count": 0,
    "ack_count": 0,
    "urg_count": 0,
    "iat_count": 0,
    "iat_sum": 0.0,
    "iat_sum_sq": 0.0,
    "last_packet_time": None,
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

def update_flow(key, packet_len, tcp_flags=None, packet_time=None):
    with flow_lock:
        now = float(packet_time) if packet_time is not None else time.time()
        flow = flows[key]

        if flow["packet_count"] == 0:
            flow["start_time"] = now
            flow["last_seen"] = now
            flow["packet_length_min"] = packet_len
            flow["packet_length_max"] = packet_len
            flow["last_packet_time"] = now
        else:
            last_packet_time = flow.get("last_packet_time")
            if last_packet_time is not None:
                iat = max(now - last_packet_time, 0.0)
                flow["iat_count"] += 1
                flow["iat_sum"] += iat
                flow["iat_sum_sq"] += iat * iat
            flow["packet_length_min"] = min(flow["packet_length_min"], packet_len)
            flow["packet_length_max"] = max(flow["packet_length_max"], packet_len)
            flow["last_packet_time"] = now

        flow["packet_count"] += 1
        flow["byte_count"] += packet_len
        flow["last_seen"] = now

        if tcp_flags:
            flow["syn_count"] += int(bool(tcp_flags.get("syn")))
            flow["ack_count"] += int(bool(tcp_flags.get("ack")))
            flow["urg_count"] += int(bool(tcp_flags.get("urg")))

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
                    "byte_count": flow["byte_count"],
                    "packet_length_min": flow["packet_length_min"],
                    "packet_length_max": flow["packet_length_max"],
                    "packet_length_mean": flow["byte_count"] / max(flow["packet_count"], 1),
                    "syn_count": flow["syn_count"],
                    "ack_count": flow["ack_count"],
                    "urg_count": flow["urg_count"],
                    "flow_iat_mean": (
                        flow["iat_sum"] / flow["iat_count"] if flow["iat_count"] else 0.0
                    ),
                    "flow_iat_std": (
                        math.sqrt(
                            max(
                                (flow["iat_sum_sq"] / flow["iat_count"])
                                - ((flow["iat_sum"] / flow["iat_count"]) ** 2),
                                0.0,
                            )
                        )
                        if flow["iat_count"]
                        else 0.0
                    ),
                }

                if flow_data["packet_count"] >= 3:
                    print(f"🧩 FLOW EXPIRED → {flow_data}")

                expired.append(flow_data)
                del flows[key]

        return expired
