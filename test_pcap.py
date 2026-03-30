# save as test_pcap.py in your project root
import sys
import os
sys.path.insert(0, '.')

from capture.gateway_sniffer import _build_features, _update_detailed_flow, _expire_detailed_flows, DETAILED_FLOWS, detailed_flow_lock
from utils.detection_service import detection_service
from scapy.all import PcapReader, IP, TCP, UDP, ICMP
import time

def test_pcap(pcap_file):
    print(f"\n{'='*55}")
    print(f"Testing: {pcap_file}")
    print('='*55)
    
    if not os.path.exists(pcap_file):
        print(f"[ERROR] File not found: {pcap_file}")
        return

    # Reset state
    with detailed_flow_lock:
        DETAILED_FLOWS.clear()

    results = {'NORMAL': 0, 'THREAT': 0, 'DDOS': 0}
    packet_count = 0
    flow_count = 0

    try:
        reader = PcapReader(pcap_file)
        for packet in reader:
            if IP not in packet:
                continue

            packet_count += 1
            src = packet[IP].src
            dst = packet[IP].dst
            pkt_len = len(packet)
            ts = float(getattr(packet, 'time', time.time()))

            sport = 0
            dport = 0
            tcp_flags = None
            window_size = 0

            if TCP in packet:
                sport = packet[TCP].sport
                dport = packet[TCP].dport
                window_size = int(getattr(packet[TCP], 'window', 0) or 0)
                tcp_flags = {
                    'SYN': bool(packet[TCP].flags & 0x02),
                    'ACK': bool(packet[TCP].flags & 0x10),
                    'URG': bool(packet[TCP].flags & 0x20),
                }
            elif UDP in packet:
                sport = packet[UDP].sport
                dport = packet[UDP].dport

            _update_detailed_flow(
                src, dst, sport, dport,
                'TCP' if TCP in packet else 'UDP' if UDP in packet else 'OTHER',
                pkt_len, ts, tcp_flags=tcp_flags, window_size=window_size
            )

        reader.close()

        # Force expire all flows
        from capture.gateway_sniffer import _expire_detailed_flows
        expired = _expire_detailed_flows(force=True)
        
        print(f"Packets processed : {packet_count}")
        print(f"Flows expired     : {len(expired)}")

        if len(expired) == 0:
            print("[ERROR] NO FLOWS EXTRACTED - pcap may be too small or wrong format")
            return

        # Run prediction on each flow
        print(f"\nFlow predictions:")
        for i, flow in enumerate(expired[:20]):  # show first 20
            features = _build_features(flow)
            if not features:
                continue
            
            flow_count += 1
            pred = detection_service.predict(features)
            state = pred['state']
            proba = pred['threat_score']
            threat_type = pred.get('threat_type', '')
            results[state] = results.get(state, 0) + 1

            flag = '[ALERT]' if state != 'NORMAL' else '[OK]'
            print(f"  {flag} Flow {i+1}: {flow.get('src_ip')}:{flow.get('src_port')} -> "
                  f"{flow.get('dst_ip')}:{flow.get('dst_port')} | "
                  f"pkts={flow.get('packet_count')} | "
                  f"state={state} | proba={proba:.4f} | type={threat_type}")

        print(f"\nSUMMARY:")
        print(f"  Total flows tested : {flow_count}")
        for state, count in results.items():
            marker = '[ALERT]' if state != 'NORMAL' else '[OK]'
            print(f"  {marker} {state}: {count}")

        if results.get('DDOS', 0) == 0 and results.get('THREAT', 0) == 0:
            print("\n[ERROR] No threats detected in this pcap")
            print("   Possible reasons:")
            print("   1. Pcap traffic doesn't match training data patterns")
            print("   2. Flows are too short (need more packets per flow)")
            print("   3. Try synflood.pcap or ddos.pcap")
        else:
            print("\n[OK] Threats detected successfully!")

    except Exception as e:
        print(f"[ERROR] {e}")
        import traceback
        traceback.print_exc()


# Test all pcap files
pcap_files = [
    'pcaps/ddos.pcap',
    'pcaps/synflood.pcap',
    'pcaps/synflood2.pcap',
    'pcaps/GoldenEye.pcap',
    'pcaps/httpflood.pcap',
    'pcaps/mini_test_attack.pcap',
    'test_attack.pcap',
]

for f in pcap_files:
    test_pcap(f)
