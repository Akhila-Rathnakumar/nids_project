"""
Traffic Monitoring Service
Integrates with existing capture/flow engine
Manages live and simulation modes
"""

import time
import threading
from collections import defaultdict, deque
from typing import Dict, List, Optional
from datetime import datetime

from flow_engine.flow_builder import flows, expire_flows, flow_key, update_flow
from flow_engine.aggregator import update_aggregate, get_aggregate
from models.db import Database
from utils.detection_service import DetectionService


class TrafficMonitor:
    """Traffic monitoring with live/simulation modes"""
    
    def __init__(self, db: Database, detection_service: DetectionService):
        self.db = db
        self.detection_service = detection_service
        self.monitoring = False
        self.monitor_thread = None
        
        self.stats = {
            'active_flows': 0,
            'total_packets': 0,
            'total_bytes': 0,
            'protocol_distribution': defaultdict(int),
            'threat_probability': 0.0,
            'ddos_probability': 0.0,
            'network_status': 'NORMAL',
            'last_update': time.time()
        }
        
        self.event_log = deque(maxlen=100)
    
    def start_monitoring(self, mode: str = 'simulation', interface: str = None, 
                        pcap_file: str = None):
        if self.monitoring:
            return
        
        self.monitoring = True
        
        if mode == 'live':
            if not interface:
                interface = "Wi-Fi"
            self.monitor_thread = threading.Thread(
                target=self._start_live_capture,
                args=(interface,),
                daemon=True
            )
        elif mode == 'simulation':
            if not pcap_file:
                pcap_file = "pcaps/synflood.pcap"
            self.monitor_thread = threading.Thread(
                target=self._start_simulation,
                args=(pcap_file,),
                daemon=True
            )
        
        self.monitor_thread.start()
        
        stats_thread = threading.Thread(target=self._collect_stats, daemon=True)
        stats_thread.start()
    
    def stop_monitoring(self):
        self.monitoring = False
    
    def _start_live_capture(self, interface: str):
        print(f"🟢 Starting live capture on {interface}")
        
        def packet_handler(packet):
            if not self.monitoring:
                return False
            self._process_packet(packet)
            return None
        
        try:
            from scapy.all import sniff
            sniff(iface=interface, prn=packet_handler, store=False, stop_filter=lambda x: not self.monitoring)
        except Exception as e:
            print(f"Capture error: {e}")
            self.monitoring = False
    
    def _start_simulation(self, pcap_file: str):
        print(f"🟣 Starting simulation: {pcap_file}")
        
        try:
            from scapy.all import rdpcap
            packets = rdpcap(pcap_file)
            last_ts = None
            speed = 1.0
            
            for packet in packets:
                if not self.monitoring:
                    break
                
                if hasattr(packet, "time"):
                    ts = float(packet.time)
                    if last_ts is not None:
                        delay = (ts - last_ts) / speed
                        if 0 < delay < 1.0:
                            time.sleep(delay)
                    last_ts = ts
                
                self._process_packet(packet)
            
            print("🟣 Simulation completed")
        except Exception as e:
            print(f"Simulation error: {e}")
        finally:
            self.monitoring = False
    
    def _process_packet(self, packet):
        try:
            from scapy.all import IP, TCP, UDP
            
            if IP not in packet:
                return
            
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst

            # Extract transport layer safely
            if TCP in packet:
                proto = "TCP"
                sport = packet[TCP].sport
                dport = packet[TCP].dport
            elif UDP in packet:
                proto = "UDP"
                sport = packet[UDP].sport
                dport = packet[UDP].dport
            else:
                return  # Ignore non-TCP/UDP

            pkt_data = {
                "ip": {"src": src_ip, "dst": dst_ip},
                "sport": sport,
                "dport": dport,
                "proto": proto
            }
            
            key = flow_key(pkt_data)
            if key is None:
                return
            
            update_flow(key, len(packet))
            
            self.stats['total_packets'] += 1
            self.stats['total_bytes'] += len(packet)
            self.stats['protocol_distribution'][proto] += 1
            
            expired = expire_flows()
            for flow in expired:
                self._process_expired_flow(flow)
        
        except Exception as e:
            # Silently skip malformed packets
            pass
    
    def _process_expired_flow(self, flow: Dict):
        update_aggregate(flow)
        aggregate_info = get_aggregate(flow['dst_ip'])
        
        result = self.detection_service.process_flow(flow, aggregate_info)
        
        self.stats['threat_probability'] = result['threat_score']
        self.stats['ddos_probability'] = result['ddos_score']
        self.stats['network_status'] = result['state']
        
        self._log_event(result)
    
    def _log_event(self, result: Dict):
        event = {
            'timestamp': datetime.now().isoformat(),
            'state': result['state'],
            'severity': result['severity'],
            'threat_score': result['threat_score'],
            'ddos_score': result['ddos_score'],
            'src_ip': result['flow'].get('src_ip'),
            'dst_ip': result['flow'].get('dst_ip'),
            'protocol': result['flow'].get('protocol')
        }
        self.event_log.append(event)
    
    def _collect_stats(self):
        while self.monitoring:
            try:
                self.stats['active_flows'] = len(flows)
                
                try:
                    self.db.save_traffic_stats(
                        active_flows=self.stats['active_flows'],
                        total_packets=self.stats['total_packets'],
                        total_bytes=self.stats['total_bytes'],
                        threat_prob=float(self.stats['threat_probability']),
                        ddos_prob=float(self.stats['ddos_probability']),
                        network_status=self.stats['network_status'],
                        protocol_dist=dict(self.stats['protocol_distribution'])
                    )
                except Exception as e:
                    print(f"Failed to save stats to DB: {e}")
                
                self.stats['last_update'] = time.time()
                
                time.sleep(5)
            except Exception as e:
                print(f"Stats collection error: {e}")
                time.sleep(5)
    
    def get_stats(self) -> Dict:
        self.stats['active_flows'] = len(flows)
        return self.stats.copy()
    
    def get_event_log(self, limit: int = 50) -> List[Dict]:
        return list(self.event_log)[-limit:]