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

# Note: We'll use scapy directly instead of gateway_sniffer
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
        
        # Statistics tracking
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
        
        # Event log (in-memory, last 100 events)
        self.event_log = deque(maxlen=100)
    
    def start_monitoring(self, mode: str = 'simulation', interface: str = None, 
                        pcap_file: str = None):
        """Start traffic monitoring"""
        if self.monitoring:
            return
        
        self.monitoring = True
        
        if mode == 'live':
            if not interface:
                interface = "Wi-Fi"  # Default
            self.monitor_thread = threading.Thread(
                target=self._start_live_capture,
                args=(interface,),
                daemon=True
            )
        elif mode == 'simulation':
            if not pcap_file:
                pcap_file = "pcaps/synflood.pcap"  # Default
            self.monitor_thread = threading.Thread(
                target=self._start_simulation,
                args=(pcap_file,),
                daemon=True
            )
        
        self.monitor_thread.start()
        
        # Start stats collection thread
        stats_thread = threading.Thread(target=self._collect_stats, daemon=True)
        stats_thread.start()
    
    def stop_monitoring(self):
        """Stop traffic monitoring"""
        self.monitoring = False
    
    def _start_live_capture(self, interface: str):
        """Start live packet capture"""
        print(f"🟢 Starting live capture on {interface}")
        
        # Custom packet handler that integrates with our system
        def packet_handler(packet):
            if not self.monitoring:
                return False  # Signal to stop
            
            self._process_packet(packet)
            return None  # Continue sniffing
        
        # Start sniffing (this will block)
        try:
            from scapy.all import sniff
            sniff(iface=interface, prn=packet_handler, store=False, stop_filter=lambda x: not self.monitoring)
        except Exception as e:
            print(f"Capture error: {e}")
            self.monitoring = False
    
    def _start_simulation(self, pcap_file: str):
        """Start PCAP replay simulation"""
        print(f"🟣 Starting simulation: {pcap_file}")
        
        try:
            from scapy.all import rdpcap
            packets = rdpcap(pcap_file)
            last_ts = None
            speed = 1.0  # Replay speed multiplier
            
            for packet in packets:
                if not self.monitoring:
                    break
                
                # Handle timing
                if hasattr(packet, "time"):
                    ts = float(packet.time)
                    if last_ts is not None:
                        delay = (ts - last_ts) / speed
                        if delay > 0 and delay < 1.0:  # Cap delay at 1 second
                            time.sleep(delay)
                    last_ts = ts
                
                self._process_packet(packet)
            
            print("🟣 Simulation completed")
        except Exception as e:
            print(f"Simulation error: {e}")
        finally:
            self.monitoring = False
    
    def _process_packet(self, packet):
        """Process a single packet"""
        try:
            from scapy.all import IP, TCP, UDP
            
            if IP not in packet:
                return
            
            # Extract packet info
            if TCP in packet:
                proto = "TCP"
                sport = packet[TCP].sport
                dport = packet[TCP].dport
            elif UDP in packet:
                proto = "UDP"
                sport = packet[UDP].sport
                dport = packet[UDP].dport
            else:
                return
            
            pkt_data = {
                "ip": {
                    "src": packet[IP].src,
                    "dst": packet[IP].dst
                },
                "sport": sport,
                "dport": dport,
                "proto": proto
            }
            
            # Update flow
            key = flow_key(pkt_data)
            update_flow(key, len(packet))
            
            # Update statistics
            self.stats['total_packets'] += 1
            self.stats['total_bytes'] += len(packet)
            self.stats['protocol_distribution'][proto] += 1
            
            # Handle expired flows
            expired = expire_flows()
            for flow in expired:
                self._process_expired_flow(flow)
        
        except Exception as e:
            print(f"Packet processing error: {e}")
    
    def _process_expired_flow(self, flow: Dict):
        """Process an expired flow through detection"""
        # Update aggregate
        update_aggregate(flow)
        aggregate_info = get_aggregate(flow['dst_ip'])
        
        # Run detection
        result = self.detection_service.process_flow(flow, aggregate_info)
        
        # Update statistics
        self.stats['threat_probability'] = result['threat_score']
        self.stats['ddos_probability'] = result['ddos_score']
        self.stats['network_status'] = result['state']
        
        # Log event
        self._log_event(result)
    
    def _log_event(self, result: Dict):
        """Log detection event"""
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
        """Periodically collect and save statistics"""
        while self.monitoring:
            try:
                # Update active flows count
                self.stats['active_flows'] = len(flows)
                
                # Save to database
                self.db.save_traffic_stats(
                    active_flows=self.stats['active_flows'],
                    total_packets=self.stats['total_packets'],
                    total_bytes=self.stats['total_bytes'],
                    threat_prob=self.stats['threat_probability'],
                    ddos_prob=self.stats['ddos_probability'],
                    network_status=self.stats['network_status'],
                    protocol_dist=dict(self.stats['protocol_distribution'])
                )
                
                self.stats['last_update'] = time.time()
                
                # Sleep for 5 seconds
                time.sleep(5)
            except Exception as e:
                print(f"Stats collection error: {e}")
                time.sleep(5)
    
    def get_stats(self) -> Dict:
        """Get current statistics"""
        self.stats['active_flows'] = len(flows)
        return self.stats.copy()
    
    def get_event_log(self, limit: int = 50) -> List[Dict]:
        """Get recent event log"""
        return list(self.event_log)[-limit:]

