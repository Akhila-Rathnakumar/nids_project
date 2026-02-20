import json
import os
from capture.gateway_sniffer import update_system_state, current_state

def test_simulation_state_machine():
    """
    Verifies that the State Machine correctly processes ML probabilities
    during a simulation event.
    """
    print("🔬 Starting Simulation State Machine Test...")
    global current_state
    
    # 1. Load Thresholds
    CONFIG_PATH = "models/thresholds.json"
    with open(CONFIG_PATH, 'r') as f:
        config = json.load(f)
        T_THR = config.get("threat_threshold", 0.75)
        D_THR = config.get("ddos_threshold", 0.80)

    # Context for the flow
    mock_flow = {"dst_ip": "192.168.1.100", "protocol": "TCP", "src_ip": "10.0.0.1"}

    # --- SCENARIO 1: Benign (Normal) ---
    state = update_system_state(0.1, 0.0, mock_flow)
    if state != "NORMAL":
        print(f"❌ FAIL: Expected NORMAL, got {state}")
        return False
    print("✅ Scenario 1: NORMAL state confirmed for low scores.")

    # --- SCENARIO 2: Specialist Threat Detected ---
    state = update_system_state(T_THR + 0.05, 0.1, mock_flow)
    if state != "THREAT":
        print(f"❌ FAIL: Expected THREAT, got {state}")
        return False
    print(f"✅ Scenario 2: THREAT state confirmed for score >= {T_THR}")

    # --- SCENARIO 3: DDoS Specialist Escalation ---
    state = update_system_state(0.9, D_THR + 0.05, mock_flow)
    if state != "DDOS":
        print(f"❌ FAIL: Expected DDOS, got {state}")
        return False
    print(f"✅ Scenario 3: DDOS state confirmed for score >= {D_THR}")

    print("
🏆 PASS: Simulation Mode state logic is 100% correct.")
    return True

if __name__ == "__main__":
    if test_simulation_state_machine():
        exit(0)
    else:
        exit(1)
