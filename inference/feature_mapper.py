import numpy as np
import pandas as pd
import joblib
import os

# =========================
# FEATURE CONTRACT SETUP
# =========================
# Path to the feature order exported from the training notebook
FEATURE_ORDER_PATH = "models/feature_order.pkl"

if os.path.exists(FEATURE_ORDER_PATH):
    FEATURES = joblib.load(FEATURE_ORDER_PATH)
    print(f"✅ Loaded feature contract from {FEATURE_ORDER_PATH}")
else:
    # Scientific Fallback (Matches training exactly)
    FEATURES = [
        "duration", "packet_count", "byte_count", "packet_rate", "byte_rate",
        "proto_tcp", "proto_udp", "proto_icmp",
        "src_ip_fan_in", "dst_port_fan_out", "payload_header_ratio"
    ]
    print("⚠️ Warning: feature_order.pkl not found. Using hardcoded 11-feature contract.")

def flow_to_features(flow):
    """
    STRICT MAPPING: Converts raw flow to the 11-feature vector.
    Ensures NaN/Inf handling, order, and names match training exactly.
    """
    # 1. Base Metrics
    duration = max(flow.get("duration", 0), 0.000001) # Avoid div by zero
    packet_count = flow.get("packet_count", 0)
    byte_count = flow.get("byte_count", 0)

    # 2. Rates
    packet_rate = packet_count / duration
    byte_rate = byte_count / duration

    # 3. Protocol One-Hot (TCP=6, UDP=17, ICMP=1)
    proto = str(flow.get("protocol", "")).upper()
    proto_num = flow.get("protocol_numeric", 0)
    
    is_tcp = 1 if (proto == "TCP" or proto_num == 6) else 0
    is_udp = 1 if (proto == "UDP" or proto_num == 17) else 0
    is_icmp = 1 if (proto == "ICMP" or proto_num == 1) else 0

    # 4. Contextual Features (Injected by sniffer)
    fan_in = flow.get("fan_in", 1)
    fan_out = flow.get("fan_out", 1)

    # 5. Behavioral: Payload-to-Header Ratio (40 bytes overhead)
    payload_ratio = byte_count / max(packet_count * 40, 1)

    # 6. Data Assembly
    data = {
        "duration": round(duration, 6),
        "packet_count": packet_count,
        "byte_count": byte_count,
        "packet_rate": round(packet_rate, 4),
        "byte_rate": round(byte_rate, 4),
        "proto_tcp": is_tcp,
        "proto_udp": is_udp,
        "proto_icmp": is_icmp,
        "src_ip_fan_in": fan_in,
        "dst_port_fan_out": fan_out,
        "payload_header_ratio": round(payload_ratio, 6)
    }

    df = pd.DataFrame([data])

    # 7. Robust Preprocessing (Matches Training Notebook)
    df.replace([np.inf, -np.inf], 0, inplace=True)
    df.fillna(0, inplace=True)

    # 8. ENFORCE ORDER & SANITY CHECK
    try:
        df = df[FEATURES]
    except KeyError as e:
        raise ValueError(f"CRITICAL: Inference feature mismatch! Missing {e}")

    assert list(df.columns) == FEATURES, "Feature order corruption detected!"
    
    return df
