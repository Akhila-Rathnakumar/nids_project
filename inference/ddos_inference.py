import pandas as pd
import joblib

ddos_model = joblib.load("models/DDoSDeployModel.pkl")
ddos_scaler = joblib.load("models/Scaler_DDoS_Deploy.pkl")

FEATURES = [
    "duration",
    "packet_count",
    "byte_count",
    "packet_rate",
    "byte_rate",
    "protocol_tcp"
]

def predict_ddos(flow):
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
    x_scaled = ddos_scaler.transform(df)

    return int(ddos_model.predict(x_scaled)[0])