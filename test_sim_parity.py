import joblib
import os
import pandas as pd
from inference.feature_mapper import flow_to_features, FEATURES

def test_simulation_feature_contract():
    """
    Test that Simulation-style flows produce the EXACT 11-feature contract.
    """
    print("🔬 Starting Simulation Feature Contract Test...")
    
    # 1. Mock a simulated flow from a PCAP
    simulated_flow = {
        "src_ip": "10.0.0.1",
        "dst_ip": "192.168.1.100",
        "src_port": 443,
        "dst_port": 50001,
        "protocol": "TCP",
        "duration": 0.5,
        "packet_count": 100,
        "byte_count": 5000,
        "fan_in": 10,
        "fan_out": 2
    }

    # 2. Extract Features
    try:
        df = flow_to_features(simulated_flow)
    except Exception as e:
        print(f"❌ FAIL: Feature extraction crashed: {e}")
        return False

    # 3. Assert Count
    if len(df.columns) != 11:
        print(f"❌ FAIL: Expected 11 features, found {len(df.columns)}")
        return False

    # 4. Assert Order & Names
    expected_order = [
        "duration", "packet_count", "byte_count", "packet_rate", "byte_rate",
        "proto_tcp", "proto_udp", "proto_icmp",
        "src_ip_fan_in", "dst_port_fan_out", "payload_header_ratio"
    ]
    
    found_order = list(df.columns)
    if found_order != expected_order:
        print(f"❌ FAIL: Feature order mismatch!")
        print(f"   Expected: {expected_order}")
        print(f"   Found:    {found_order}")
        return False

    # 5. Assert One-Hot Logic
    if df['proto_tcp'].iloc[0] != 1 or df['proto_udp'].iloc[0] != 0:
        print("❌ FAIL: Protocol one-hot encoding is incorrect.")
        return False

    # 6. Assert Context Injection
    if df['src_ip_fan_in'].iloc[0] != 10 or df['dst_port_fan_out'].iloc[0] != 2:
        print("❌ FAIL: Contextual features (fan_in/fan_out) not correctly mapped.")
        return False

    print("✅ PASS: Simulation Mode feature contract is identical to Live Mode.")
    return True

if __name__ == "__main__":
    if test_simulation_feature_contract():
        exit(0)
    else:
        exit(1)
