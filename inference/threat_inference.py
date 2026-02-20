import joblib
import pandas as pd
import numpy as np
import json
import os
from .feature_mapper import flow_to_features, FEATURES

# =========================
# LOAD ARTIFACTS
# =========================
MODEL_PATH = "models/threat_model.pkl"
SCALER_PATH = "models/scaler.pkl"
CONFIG_PATH = "models/thresholds.json"

if not all(os.path.exists(p) for p in [MODEL_PATH, SCALER_PATH]):
    raise FileNotFoundError(f"CRITICAL: Missing ML artifacts! Ensure {MODEL_PATH} and {SCALER_PATH} exist.")

threat_model = joblib.load(MODEL_PATH)
threat_scaler = joblib.load(SCALER_PATH)

# Load Thresholds from JSON (Fail-safe defaults)
if os.path.exists(CONFIG_PATH):
    with open(CONFIG_PATH, 'r') as f:
        config = json.load(f)
        THREAT_THRESHOLD = config.get("threat_threshold", 0.75)
else:
    THREAT_THRESHOLD = 0.75
    print(f"⚠️ Warning: {CONFIG_PATH} not found. Using default threat threshold: {THREAT_THRESHOLD}")

# =========================
# EXPLAINABILITY (XAI)
# =========================
def explain_threat(df_scaled):
    """Simple feature importance explainer for Random Forest."""
    try:
        importances = threat_model.feature_importances_
        # df_scaled is likely a 2D numpy array from scaler.transform
        values = df_scaled[0]
        
        feature_impacts = []
        for i, feat in enumerate(FEATURES):
            # Contribution = importance * scaled_value
            impact = importances[i] * values[i]
            feature_impacts.append((feat, impact))
        
        # Sort by impact
        feature_impacts.sort(key=lambda x: x[1], reverse=True)
        
        # Top 2 contributors
        top_reasons = [f"{feat.replace('_', ' ').title()}" for feat, _ in feature_impacts[:2]]
        return f"Triggered by: {', '.join(top_reasons)}"
    except Exception as e:
        return f"Explanation unavailable: {str(e)}"

# =========================
# PREDICTION
# =========================
def predict_threat(flow, return_score=False):
    """
    Computes P(Attack) and returns score/reason.
    Guards ensure probability is in [0,1].
    """
    try:
        df = flow_to_features(flow)
        x_scaled = threat_scaler.transform(df)

        # Use predict_proba for score
        probs = threat_model.predict_proba(x_scaled)[0]
        
        # Robust class indexing
        classes = list(threat_model.classes_)
        if 1 in classes:
            idx = classes.index(1)
            score = float(probs[idx])
        else:
            # If model only has class 0, probability of 1 is 0.0
            score = 0.0

        # Guard: Probability range check
        if not (0.0 <= score <= 1.0):
            raise ValueError(f"Invalid probability score detected: {score}")

        if return_score:
            reason = explain_threat(x_scaled) if score >= THREAT_THRESHOLD else "Normal Activity"
            return score, reason
        
        return int(score >= THREAT_THRESHOLD)
    
    except Exception as e:
        print(f"❌ Threat Inference Error: {e}")
        return (0.0, "Error") if return_score else 0
