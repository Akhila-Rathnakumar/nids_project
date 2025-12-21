import pandas as pd
import joblib

# =========================
# LOAD MODEL & SCALER
# =========================
threat_model = joblib.load("models/ThreatDeployModel.pkl")
threat_scaler = joblib.load("models/Scaler_Threat_Deploy.pkl")

# =========================
# FEATURES (MUST MATCH TRAINING)
# =========================
FEATURES = [
    "duration",
    "packet_count",
    "byte_count",
    "packet_rate",
    "byte_rate",
    "protocol_tcp"
]

# =========================
# PREDICTION
# =========================
def predict_threat(flow, return_score=False):
    duration = flow["duration"]
    packet_count = flow["packet_count"]
    byte_count = flow["byte_count"]
    
    # Prevent division by zero
    if duration <= 0:
        duration = 0.001

    data = {
        "duration": duration,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "packet_rate": packet_count / duration,
        "byte_rate": byte_count / duration,
        "protocol_tcp": 1 if flow["protocol"] == "TCP" else 0
    }

    df = pd.DataFrame([data], columns=FEATURES)
    x_scaled = threat_scaler.transform(df)

    score = threat_model.predict_proba(x_scaled)[0][1]
    return score if return_score else int(score >= 0.7)
