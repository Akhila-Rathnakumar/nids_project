import math
import os

import joblib
import numpy as np
import pandas as pd


DEFAULT_FEATURE_ORDER = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Active Mean",
    "Idle Mean",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "min_seg_size_forward",
]


def _load_feature_order():
    feature_path = "models/features.pkl"
    if os.path.exists(feature_path):
        try:
            return list(joblib.load(feature_path))
        except Exception:
            return DEFAULT_FEATURE_ORDER
    return DEFAULT_FEATURE_ORDER


REQUIRED_FEATURES = _load_feature_order()
FEATURES = REQUIRED_FEATURES


def _safe_number(value, default=0.0):
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return default

    if not math.isfinite(numeric):
        return default
    return numeric


def build_detection_features(flow):
    duration_seconds = max(_safe_number(flow.get("duration", 0.0)), 0.000001)
    duration_microseconds = duration_seconds * 1_000_000.0
    packet_count = _safe_number(flow.get("packet_count", 0.0))
    byte_count = _safe_number(flow.get("byte_count", 0.0))
    packet_length_max = _safe_number(flow.get("packet_length_max", 0.0))
    packet_length_min = _safe_number(flow.get("packet_length_min", 0.0))
    average_packet_size = byte_count / max(packet_count, 1.0)
    flow_iat_mean = _safe_number(flow.get("flow_iat_mean", 0.0)) * 1_000_000.0
    flow_iat_std = _safe_number(flow.get("flow_iat_std", 0.0)) * 1_000_000.0

    features = {
        "Flow Duration": duration_microseconds,
        "Total Fwd Packets": packet_count,
        "Total Backward Packets": 0.0,
        "Total Length of Fwd Packets": byte_count,
        "Total Length of Bwd Packets": 0.0,
        "Fwd Packet Length Max": packet_length_max,
        "Fwd Packet Length Min": packet_length_min,
        "Fwd Packet Length Mean": average_packet_size,
        "Bwd Packet Length Max": 0.0,
        "Bwd Packet Length Min": 0.0,
        "Bwd Packet Length Mean": 0.0,
        "Flow Bytes/s": byte_count / duration_seconds,
        "Flow Packets/s": packet_count / duration_seconds,
        "Flow IAT Mean": flow_iat_mean,
        "Flow IAT Std": flow_iat_std,
        "Fwd IAT Mean": flow_iat_mean,
        "Bwd IAT Mean": 0.0,
        "SYN Flag Count": _safe_number(flow.get("syn_count", 0.0)),
        "ACK Flag Count": _safe_number(flow.get("ack_count", 0.0)),
        "URG Flag Count": _safe_number(flow.get("urg_count", 0.0)),
        "Average Packet Size": average_packet_size,
        "Avg Fwd Segment Size": average_packet_size,
        "Active Mean": _safe_number(flow.get("active_mean", 0.0)),
        "Idle Mean": _safe_number(flow.get("idle_mean", 0.0)),
        "Init_Win_bytes_forward": _safe_number(
            flow.get("Init_Win_bytes_forward", flow.get("init_win_bytes_forward", 0.0))
        ),
        "Init_Win_bytes_backward": _safe_number(
            flow.get("Init_Win_bytes_backward", flow.get("init_win_bytes_backward", 0.0))
        ),
        "min_seg_size_forward": _safe_number(
            flow.get("min_seg_size_forward", flow.get("min_seg_size_fwd", 0.0))
        ),
    }

    ordered_features = {}
    for feature_name in REQUIRED_FEATURES:
        ordered_features[feature_name] = _safe_number(features.get(feature_name, 0.0), 0.0)

    return ordered_features


def flow_to_features(flow):
    df = pd.DataFrame([build_detection_features(flow)], columns=REQUIRED_FEATURES)
    df.replace([np.inf, -np.inf], 0, inplace=True)
    df.fillna(0, inplace=True)
    return df


def extract_ddos_features(flow):
    return flow_to_features(flow)
