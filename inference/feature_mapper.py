import numpy as np
import pandas as pd

FEATURE_ORDER = [
    "duration",
    "packet_count",
    "byte_count",
    "packet_rate",
    "byte_rate",
    "protocol_tcp"
]

def flow_to_features(flow):
    duration = flow["duration"]
    
    # Prevent division by zero
    if duration <= 0:
        duration = 0.001

    packet_rate = flow["packet_count"] / duration
    byte_rate = flow["byte_count"] / duration

    data = {
        "duration": duration,
        "packet_count": flow["packet_count"],
        "byte_count": flow["byte_count"],
        "packet_rate": packet_rate,
        "byte_rate": byte_rate,
        "protocol_tcp": 1 if flow["protocol"] == "TCP" else 0
    }

    return pd.DataFrame([data], columns=FEATURE_ORDER)