
import requests
import time
import json

BASE_URL = "http://localhost:5001"
SESSION = requests.Session()

def login():
    print("[*] Logging in...")
    resp = SESSION.post(f"{BASE_URL}/api/admin/login", json={"username": "admin", "password": "admin123"})
    if resp.status_code == 200 and resp.json().get("success"):
        print("[+] Login Success")
        return True
    print(f"[-] Login Failed: {resp.text}")
    return False

def start_simulation():
    print("[*] Starting Simulation...")
    # Using a known pcap file or generic one. Assuming 'capture.pcap' or similar exists in pcaps folder or we send empty if using default logic?
    # Based on app.py, if mode=simulation, pcap_file is required.
    # Let's check available pcaps first? creating dummy value
    resp = SESSION.post(f"{BASE_URL}/api/monitor/start", json={
        "mode": "simulation",
        "pcap_file": "normal.pcap" # We might need to make sure this file exists or use one from the dir
    })
    print(f"Start Response: {resp.text}")

def check_stats():
    print("[*] Polling Stats...")
    for _ in range(5):
        resp = requests.get(f"{BASE_URL}/api/dashboard/stats")
        data = resp.json()
        print(f"Stats: {json.dumps(data, indent=2)}")
        time.sleep(2)

if __name__ == "__main__":
    if login():
        start_simulation()
        check_stats()
