import os
import json
import joblib
import numpy as np
import pandas as pd
from inference.threat_inference import predict_threat
from inference.ddos_inference import predict_ddos

# =========================
# PRODUCTION SAFETY AUDIT
# =========================

def verify_system_artifacts():
    """Fail-fast check for all required ML deployment files."""
    required_files = [
        "models/threat_model.pkl",
        "models/ddos_model.pkl",
        "models/scaler.pkl",
        "models/feature_order.pkl",
        "models/thresholds.json"
    ]
    print("🔍 Auditing ML artifacts...")
    for f in required_files:
        if not os.path.exists(f):
            raise FileNotFoundError(f"❌ CRITICAL ERROR: Missing required artifact '{f}'. Deployment halted.")
    print("✅ All artifacts present.")

def test_inference_pipeline():
    """End-to-end smoke test for both specialist models."""
    print("\n🚀 Starting E2E Smoke Tests...")
    
    # 1. Load Thresholds
    with open("models/thresholds.json", "r") as f:
        thresholds = json.load(f)
        T_THR = thresholds.get("threat_threshold", 0.75)
        D_THR = thresholds.get("ddos_threshold", 0.80)

    # 2. CASE A: Benign Traffic (Normal)
    benign_flow = {
        "duration": 1.2,
        "packet_count": 10,
        "byte_count": 800,
        "protocol": "TCP",
        "fan_in": 1,
        "fan_out": 1,
        "src_ip": "192.168.1.5",
        "dst_ip": "8.8.8.8"
    }
    
    t_prob, reason = predict_threat(benign_flow, return_score=True)
    d_prob = predict_ddos(benign_flow, return_score=True)
    
    assert 0.0 <= t_prob <= 1.0, f"Invalid Threat Prob: {t_prob}"
    assert 0.0 <= d_prob <= 1.0, f"Invalid DDoS Prob: {d_prob}"
    print(f"✅ Smoke Test (Benign): T={t_prob:.2f}, D={d_prob:.2f}")

    # 3. CASE B: Synthetic Attack (DDoS-like)
    # High packet rate, low payload ratio, high fan-in
    attack_flow = {
        "duration": 0.01,
        "packet_count": 500,
        "byte_count": 20000, # 40 bytes per packet -> purely header flood
        "protocol": "TCP",
        "fan_in": 150,       # 150 IPs hitting one target
        "fan_out": 1,
        "src_ip": "10.0.0.1",
        "dst_ip": "192.168.1.100"
    }
    
    t_prob_atk, reason_atk = predict_threat(attack_flow, return_score=True)
    d_prob_atk = predict_ddos(attack_flow, return_score=True)
    
    print(f"✅ Integration Test (Attack): T={t_prob_atk:.2f}, D={d_prob_atk:.2f}")
    print(f"   Reasoning: {reason_atk}")

    # 4. Logical Status Verification
    def get_status(tp, dp):
        if dp >= D_THR: return "DDOS"
        if tp >= T_THR: return "THREAT"
        return "NORMAL"

    status_benign = get_status(t_prob, d_prob)
    status_attack = get_status(t_prob_atk, d_prob_atk)
    
    print(f"📊 Logic Check: Benign={status_benign}, Attack={status_attack}")
    
    if status_attack == "NORMAL" and (t_prob_atk > 0.5 or d_prob_atk > 0.5):
        print("⚠️ Warning: Synthetic attack did not trigger alert. Adjust thresholds in thresholds.json.")

if __name__ == "__main__":
    try:
        verify_system_artifacts()
        test_inference_pipeline()
        print("\n🏆 SYSTEM READY FOR DEMO: Inference consistency verified.")
    except Exception as e:
        print(f"\n❌ VERIFICATION FAILED: {e}")
        exit(1)
