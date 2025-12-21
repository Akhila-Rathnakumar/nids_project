import joblib

threat_model = joblib.load("models/ThreatDeployModel.pkl")
threat_scaler = joblib.load("models/Scaler_Threat_Deploy.pkl")

ddos_model = joblib.load("models/DDoSDeployModel.pkl")
ddos_scaler = joblib.load("models/Scaler_DDoS_Deploy.pkl")

print("✅ All models and scalers loaded successfully")
