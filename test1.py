# save as test_models.py — replaces the old one
import joblib
import numpy as np

model_binary  = joblib.load('models/model_binary.pkl')
model_threat  = joblib.load('models/model_threat.pkl')
label_encoder = joblib.load('models/label_encoder.pkl')
features_list = joblib.load('models/features.pkl')

def predict(feat):
    X = np.array([[feat.get(f, 0) for f in features_list]])
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    p = model_binary.predict_proba(X)[0][1]
    if p < 0.40:
        state = '🟢 NORMAL'
    elif p < 0.72:
        state = '🟡 DDOS LIKELY'
    else:
        t = label_encoder.inverse_transform(model_threat.predict(X))[0]
        state = f'🔴 {t.upper()}'
    return state, round(p, 4)

print("="*55)
print("  FULL MODEL TEST")
print("="*55)

# Real BENIGN pattern from this dataset
t1 = {
    'Flow Duration': 112740690, 'Total Fwd Packets': 32,
    'Total Backward Packets': 16,
    'Total Length of Fwd Packets': 6448,
    'Total Length of Bwd Packets': 1152,
    'Fwd Packet Length Max': 403, 'Fwd Packet Length Min': 0,
    'Fwd Packet Length Mean': 201.5, 'Bwd Packet Length Max': 72,
    'Bwd Packet Length Min': 72, 'Bwd Packet Length Mean': 72.0,
    'Flow Bytes/s': 67.4, 'Flow Packets/s': 0.43,
    'Flow IAT Mean': 2398738.0, 'Flow IAT Std': 5798697.0,
    'Fwd IAT Mean': 3636796.0, 'Bwd IAT Mean': 7516023.0,
    'SYN Flag Count': 0, 'ACK Flag Count': 48, 'URG Flag Count': 0,
    'Average Packet Size': 158.3, 'Avg Fwd Segment Size': 201.5,
    'Active Mean': 359.4, 'Idle Mean': 16105402.0,
    'Init_Win_bytes_forward': 377, 'Init_Win_bytes_backward': 2079,
    'min_seg_size_forward': 32,
}

# Real DDoS pattern from this dataset
t2 = {
    'Flow Duration': 9157589, 'Total Fwd Packets': 8,
    'Total Backward Packets': 6,
    'Total Length of Fwd Packets': 20,
    'Total Length of Bwd Packets': 11595,
    'Fwd Packet Length Max': 20, 'Fwd Packet Length Min': 0,
    'Fwd Packet Length Mean': 2.5, 'Bwd Packet Length Max': 4380,
    'Bwd Packet Length Min': 0, 'Bwd Packet Length Mean': 1932.5,
    'Flow Bytes/s': 1268.3, 'Flow Packets/s': 1.53,
    'Flow IAT Mean': 704429.9, 'Flow IAT Std': 2233504.0,
    'Fwd IAT Mean': 1308227.0, 'Bwd IAT Mean': 216681.0,
    'SYN Flag Count': 2, 'ACK Flag Count': 13, 'URG Flag Count': 0,
    'Average Packet Size': 829.6, 'Avg Fwd Segment Size': 2.5,
    'Active Mean': 1084925.0, 'Idle Mean': 8072664.0,
    'Init_Win_bytes_forward': 8192, 'Init_Win_bytes_backward': 229,
    'min_seg_size_forward': 20,
}

# Real Portscan pattern from this dataset
t3 = {
    'Flow Duration': 44, 'Total Fwd Packets': 1,
    'Total Backward Packets': 1,
    'Total Length of Fwd Packets': 0,
    'Total Length of Bwd Packets': 0,
    'Fwd Packet Length Max': 0, 'Fwd Packet Length Min': 0,
    'Fwd Packet Length Mean': 0.0, 'Bwd Packet Length Max': 0,
    'Bwd Packet Length Min': 0, 'Bwd Packet Length Mean': 0.0,
    'Flow Bytes/s': 0.0, 'Flow Packets/s': 45454.5,
    'Flow IAT Mean': 44.0, 'Flow IAT Std': 0.0,
    'Fwd IAT Mean': 0.0, 'Bwd IAT Mean': 0.0,
    'SYN Flag Count': 1, 'ACK Flag Count': 1, 'URG Flag Count': 0,
    'Average Packet Size': 0.0, 'Avg Fwd Segment Size': 0.0,
    'Active Mean': 0.0, 'Idle Mean': 0.0,
    'Init_Win_bytes_forward': 1024, 'Init_Win_bytes_backward': 0,
    'min_seg_size_forward': 24,
}

tests = [
    ("Normal traffic", t1, "NORMAL"),
    ("DDoS attack",    t2, "DDOS"),
    ("Port scan",      t3, "PORTSCAN"),
]

all_pass = True
for name, feat, expected in tests:
    state, proba = predict(feat)
    ok = '✅' if expected.lower() in state.lower() else '❌'
    if ok == '❌': all_pass = False
    print(f"\n{ok} {name}")
    print(f"   Expected : {expected}")
    print(f"   Got      : {state}  (proba={proba})")

print("\n" + "="*55)
if all_pass:
    print("✅ ALL TESTS PASSED — models are ready!")
    print("   Start your Flask server and test the dashboard")
else:
    print("❌ SOME TESTS FAILED — paste output here")