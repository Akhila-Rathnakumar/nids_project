import joblib
import numpy as np

# Load models
model_binary  = joblib.load('models/model_binary.pkl')
model_threat  = joblib.load('models/model_threat.pkl')
label_encoder = joblib.load('models/label_encoder.pkl')
features_list = joblib.load('models/features.pkl')

print("=" * 55)
print("FEATURE LIST LOADED:")
print("=" * 55)
for i, f in enumerate(features_list):
    print(f"  {i:02d}. {f}")

print("\n" + "=" * 55)
print("LABEL CLASSES IN THREAT MODEL:")
print("=" * 55)
print(label_encoder.classes_)

print("\n" + "=" * 55)
print("TEST 1 — All zeros input (missing features)")
print("=" * 55)
X_zeros = np.zeros((1, len(features_list)))
proba = model_binary.predict_proba(X_zeros)[0][1]
print(f"  Attack probability: {proba:.4f}")
print(f"  → State would be: {'DDOS' if proba>=0.72 else 'THREAT' if proba>=0.40 else 'NORMAL'}")

print("\n" + "=" * 55)
print("TEST 2 — Realistic NORMAL traffic values")
print("=" * 55)
normal_features = {
    'Flow Duration': 5000000,
    'Total Fwd Packets': 10,
    'Total Backward Packets': 8,
    'Total Length of Fwd Packets': 1200,
    'Total Length of Bwd Packets': 900,
    'Fwd Packet Length Max': 200,
    'Fwd Packet Length Min': 40,
    'Fwd Packet Length Mean': 120.0,
    'Bwd Packet Length Max': 180,
    'Bwd Packet Length Min': 40,
    'Bwd Packet Length Mean': 112.5,
    'Flow Bytes/s': 420.0,
    'Flow Packets/s': 3.6,
    'Flow IAT Mean': 500000.0,
    'Flow IAT Std': 100000.0,
    'Fwd IAT Mean': 600000.0,
    'Bwd IAT Mean': 700000.0,
    'SYN Flag Count': 1,
    'ACK Flag Count': 8,
    'URG Flag Count': 0,
    'Average Packet Size': 115.0,
    'Avg Fwd Segment Size': 120.0,
    'Active Mean': 1000000.0,
    'Idle Mean': 2000000.0,
}
X_normal = np.array([[normal_features.get(f, 0) for f in features_list]])
proba2 = model_binary.predict_proba(X_normal)[0][1]
print(f"  Attack probability: {proba2:.4f}")
print(f"  → State would be: {'DDOS' if proba2>=0.72 else 'THREAT' if proba2>=0.40 else 'NORMAL'}")

print("\n" + "=" * 55)
print("TEST 3 — Realistic DDoS traffic values")
print("=" * 55)
ddos_features = {
    'Flow Duration': 50000,
    'Total Fwd Packets': 1000,
    'Total Backward Packets': 2,
    'Total Length of Fwd Packets': 60000,
    'Total Length of Bwd Packets': 120,
    'Fwd Packet Length Max': 60,
    'Fwd Packet Length Min': 60,
    'Fwd Packet Length Mean': 60.0,
    'Bwd Packet Length Max': 60,
    'Bwd Packet Length Min': 60,
    'Bwd Packet Length Mean': 60.0,
    'Flow Bytes/s': 1200000.0,
    'Flow Packets/s': 20000.0,
    'Flow IAT Mean': 50.0,
    'Flow IAT Std': 10.0,
    'Fwd IAT Mean': 50.0,
    'Bwd IAT Mean': 50.0,
    'SYN Flag Count': 1000,
    'ACK Flag Count': 0,
    'URG Flag Count': 0,
    'Average Packet Size': 60.0,
    'Avg Fwd Segment Size': 60.0,
    'Active Mean': 50000.0,
    'Idle Mean': 0.0,
}
X_ddos = np.array([[ddos_features.get(f, 0) for f in features_list]])
proba3 = model_binary.predict_proba(X_ddos)[0][1]
print(f"  Attack probability: {proba3:.4f}")
print(f"  → State would be: {'DDOS' if proba3>=0.72 else 'THREAT' if proba3>=0.40 else 'NORMAL'}")

print("\n" + "=" * 55)
print("TEST 4 — What your live capture actually sends")
print("(checking feature mapping in detection service)")
print("=" * 55)

# Try to import your detection service and see what features it builds
try:
    import sys
    sys.path.insert(0, '.')
    from utils.detection_service import DetectionService
    ds = DetectionService.__new__(DetectionService)
    print("  DetectionService imported OK")
except Exception as e:
    print(f"  Could not import DetectionService: {e}")