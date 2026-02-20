from models.db import Database
import os
import time
import requests
import json
from dotenv import load_dotenv

load_dotenv()
db = Database(
    host=os.getenv('DB_HOST', 'localhost'),
    user=os.getenv('DB_USER', 'root'),
    password=os.getenv('DB_PASSWORD', 'password'),
    database=os.getenv('DB_NAME', 'nids_db')
)

admin = db.fetch_one("SELECT username, password_hash FROM admins LIMIT 1")
print(f"Found admin in DB: {admin}")

s = requests.Session()
if admin:
    res = s.post('http://127.0.0.1:5000/api/admin/login', json={
        "username": admin["username"],
        "password": admin["password_hash"]
    })
    print("Login:", res.status_code)

    res = s.post('http://127.0.0.1:5000/api/monitor/start', json={
        "mode": "simulation",
        "pcap_file": "c:/Users/abhis/Desktop/Network-Intrusion-Detection-System/test_attack.pcap"
    })
    print("Start Monitor:", res.status_code)

    for i in range(5):
        time.sleep(2)
        try:
            res_stats = s.get('http://127.0.0.1:5000/api/dashboard/stats').json()
            res_flows = s.get('http://127.0.0.1:5000/api/dashboard/flows').json()
            num_flows = len(res_flows.get('data', [])) if res_flows.get('success') else str(res_flows)
            print(f"[Sec {i*2}] Stats Active Flows: {res_stats['data'].get('active_flows', 0)} | Live Inspector Flows: {num_flows} | Threat: {res_stats['data'].get('threat_score', 0)}")
        except Exception as e:
            print("Error polling:", e)
    
    # Check gateway sniffer internal state manually through db
    print("Sending stop monitor")
    s.post('http://127.0.0.1:5000/api/monitor/stop')
