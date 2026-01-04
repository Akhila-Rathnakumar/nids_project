import time, threading, json
from typing import Dict, List
from models.db import Database
from capture.gateway_sniffer import ENGINE_STATE, EVENT_LOG, PENDING_ALERTS, stop_sniffing

class TrafficMonitor:
    def __init__(self, db: Database, detection_service=None):
        self.db = db
        self.monitoring = False
        self.stats = {}

    def start_monitoring(self, **kwargs):
        self.monitoring = True; stop_sniffing.clear()
        threading.Thread(target=self._collect_stats, daemon=True).start()

    def stop_monitoring(self):
        self.monitoring = False; stop_sniffing.set()

    def _collect_stats(self):
        while self.monitoring:
            try:
                state = ENGINE_STATE.get("current_state", "NORMAL")
                
                # Retrieve new metrics
                proto_dist = ENGINE_STATE.get("protocol_distribution", {})
                top_sources = ENGINE_STATE.get("top_sources", {})
                target_ports = ENGINE_STATE.get("target_ports", {})
                packet_sizes = ENGINE_STATE.get("packet_sizes", {})
                
                if self.db:
                    self.db.save_traffic_stats(
                        active_flows=ENGINE_STATE.get("active_flows", 0),
                        total_packets=ENGINE_STATE.get("total_packets", 0),
                        total_bytes=ENGINE_STATE.get("total_bytes", 0),
                        threat_prob=1.0 if state == "THREAT" else (0.5 if state == "DDOS" else 0.0),
                        ddos_prob=1.0 if state == "DDOS" else 0.0,
                        network_status=state,
                        protocol_dist=proto_dist,
                        top_sources=top_sources,
                        target_ports=target_ports,
                        packet_sizes=packet_sizes
                    )
                
                while PENDING_ALERTS:
                    alert = PENDING_ALERTS.popleft()
                    if self.db: self.db.insert_alert(**alert)

                time.sleep(1)
            except Exception as e:
                print(f"[Monitor Error] {e}"); time.sleep(5)

    def get_stats(self) -> Dict:
        return ENGINE_STATE.copy()

    def get_event_log(self, limit=50) -> List[Dict]:
        return list(EVENT_LOG)[-limit:]