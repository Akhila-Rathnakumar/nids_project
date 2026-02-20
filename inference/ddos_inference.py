import joblib
import pandas as pd
import numpy as np
import json
import os
from .feature_mapper import flow_to_features

# =========================
# LOAD ARTIFACTS
# =========================
MODEL_PATH = "models/ddos_model.pkl"
SCALER_PATH = "models/scaler.pkl"  # Specialist models use the Master Scaler
CONFIG_PATH = "models/thresholds.json"

if not all(os.path.exists(p) for p in [MODEL_PATH, SCALER_PATH]):
    raise FileNotFoundError(f"CRITICAL: Missing DDoS artifacts! Ensure {MODEL_PATH} and {SCALER_PATH} exist.")

ddos_model = joblib.load(MODEL_PATH)
ddos_scaler = joblib.load(SCALER_PATH)

# Load Thresholds from JSON (Fail-safe defaults)
if os.path.exists(CONFIG_PATH):
    with open(CONFIG_PATH, 'r') as f:
        config = json.load(f)
        DDOS_THRESHOLD = config.get("ddos_threshold", 0.80)
else:
    DDOS_THRESHOLD = 0.80
    print(f"⚠️ Warning: {CONFIG_PATH} not found. Using default DDoS threshold: {DDOS_THRESHOLD}")

# =========================
# PREDICTION
# =========================
def predict_ddos(flow, return_score=True):
    """
    Computes P(DDoS) using the Specialist DDoS model.
    Guards ensure probability is in [0,1].
    """
    try:
        df = flow_to_features(flow)
        x_scaled = ddos_scaler.transform(df)

        # Use predict_proba for score
        probs = ddos_model.predict_proba(x_scaled)[0]
        
        # Robust class indexing
        classes = list(ddos_model.classes_)
        if 1 in classes:
            idx = classes.index(1)
            score = float(probs[idx])
        else:
            # If model only has class 0, probability of 1 is 0.0
            score = 0.0

        # Guard: Probability range check
        if not (0.0 <= score <= 1.0):
            raise ValueError(f"Invalid DDoS risk score detected: {score}")

        return score if return_score else int(score >= DDOS_THRESHOLD)

    except Exception as e:
        print(f"❌ DDoS Inference Error: {e}")
        return 0.0 if return_score else 0
