"""
Traffic Monitor Adapter
"""

import time
import threading
import json
from typing import Dict, List
from models.db import Database

# 🔗 SINGLE SOURCE OF TRUTH
from capture.gateway_sniffer import (
    ENGINE_STATE,
    EVENT_LOG,
    PENDING_ALERTS, # Import the queue
    start_sniffing,
    replay_pcap,
    stop_sniffing,
)

class TrafficMonitor:
    def __init__(self, db: Database, detection_service=None):
        self.db = db
        self.monitoring = False
        self.mode = "simulation"

        self.stats = {
            "active_flows": 0,
            "total_packets": 0,
            "total_bytes": 0,
            "protocol_distribution": {"TCP": 0, "UDP": 0, "ICMP": 0},
            "threat_probability": 0.0,
            "ddos_probability": 0.0,
            "network_status": "NORMAL",
            "last_update": time.time(),
        }

    def start_monitoring(self, mode="simulation", interface="Wi-Fi", pcap_file=None):
        self.monitoring = True
        self.mode = mode
        stop_sniffing.clear()
        threading.Thread(target=self._collect_stats, daemon=True).start()

    def stop_monitoring(self):
        self.monitoring = False
        stop_sniffing.set()

    def _collect_stats(self):
        """Periodically pull ENGINE_STATE and persist to DB"""
        while self.monitoring:
            try:
                # 1. READ STATS
                state = ENGINE_STATE.get("current_state", "NORMAL")
                packets = ENGINE_STATE.get("total_packets", 0)
                bytes_count = ENGINE_STATE.get("total_bytes", 0)
                active_flows = ENGINE_STATE.get("active_flows", 0)
                protocols = ENGINE_STATE.get("protocol_distribution", {})
                
                self.stats["network_status"] = state
                self.stats["total_packets"] = packets
                self.stats["total_bytes"] = bytes_count
                self.stats["active_flows"] = active_flows
                self.stats["protocol_distribution"] = protocols
                
                self.stats["threat_probability"] = 1.0 if state == "THREAT" else (0.5 if state == "DDOS" else 0.0)
                self.stats["ddos_probability"] = 1.0 if state == "DDOS" else 0.0
                
                # 2. SAVE STATS TO DB
                if self.db and hasattr(self.db, 'save_traffic_stats'):
                    try: proto_dist = json.dumps(protocols)
                    except: proto_dist = "{}"

                    self.db.save_traffic_stats(
                        active_flows=self.stats["active_flows"],
                        total_packets=self.stats["total_packets"],
                        total_bytes=self.stats["total_bytes"],
                        threat_prob=self.stats["threat_probability"],
                        ddos_prob=self.stats["ddos_probability"],
                        network_status=state,
                        protocol_dist=proto_dist
                    )

                # 3. PROCESS ALERTS (Pop from queue and save to DB)
                while PENDING_ALERTS:
                    alert = PENDING_ALERTS.popleft()
                    if self.db and hasattr(self.db, 'insert_alert'):
                        self.db.insert_alert(
                            alert_type=alert["alert_type"],
                            severity=alert["severity"],
                            message=alert["message"],
                            dst_ip=alert["dst_ip"],
                            protocol=alert["protocol"],
                            threat_score=alert["threat_score"]
                        )
                        print(f"💾 Saved alert to DB: {alert['message']}")

                time.sleep(1)

            except Exception as e:
                print(f"[TrafficMonitor] Stats error: {str(e)}")
                time.sleep(5)

    def get_stats(self) -> Dict:
        return self.stats.copy()

    def get_event_log(self, limit: int = 50) -> List[Dict]:
        cleaned = []
        logs = list(EVENT_LOG)
        for event in reversed(logs[-limit:]):
            cleaned.append({
                "timestamp": event.get("timestamp", time.strftime("%H:%M:%S")),
                "message": event.get("message", "Network activity"),
                "protocol": event.get("protocol", "N/A"),
                "severity": event.get("severity", "LOW")
            })
        return cleaned