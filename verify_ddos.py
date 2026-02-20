import time
from collections import defaultdict
from scapy.all import rdpcap, TCP, UDP
from inference.feature_mapper import flow_to_features, FEATURES
from inference.ddos_inference import predict_ddos
from flow_engine.aggregator import update_aggregate, is_ddos_by_flow_count
import warnings
warnings.filterwarnings('ignore')

print("Evaluating PCAP offline...")
pcap = "c:/Users/abhis/Desktop/Network-Intrusion-Detection-System/test_attack.pcap"
packets = rdpcap(pcap)

flows = defaultdict(list)
for p in packets:
    if not p.haslayer('IP'): continue
    ip = p['IP']
    proto = 'TCP' if p.haslayer(TCP) else ('UDP' if p.haslayer(UDP) else "OTHER")
    sport = p[TCP].sport if proto=='TCP' else (p[UDP].sport if proto=='UDP' else 0)
    dport = p[TCP].dport if proto=='TCP' else (p[UDP].dport if proto=='UDP' else 0)
    
    key = (ip.src, ip.dst, sport, dport, proto)
    flows[key].append(p)

out = []
out.append("Evaluating PCAP offline...")
out.append(f"Total packets: {len(packets)} | Extracted unique flows: {len(flows)}")

for k, pkt_list in list(flows.items())[:5]:
    byte_count = sum(len(p) for p in pkt_list)
    start = pkt_list[0].time
    end = pkt_list[-1].time
    duration = max(float(end - start), 0.001)

    flow_obj = {
        "src_ip": k[0], "dst_ip": k[1], 
        "protocol": k[4], 
        "duration": duration,
        "packet_count": len(pkt_list),
        "byte_count": byte_count,
        "fan_in": 1, "fan_out": 1 # baseline
    }
    
    update_aggregate(flow_obj)
    
    df = flow_to_features(flow_obj)
    ddos_risk = predict_ddos(flow_obj)
    
    out.append("\n--- Flow Sample ---")
    out.append(f"Features: {df.to_dict(orient='records')[0]}")
    out.append(f"DDoS ML Score: {ddos_risk}")

is_volumetric, _ = is_ddos_by_flow_count(list(flows.keys())[0][1])
out.append(f"\nVolumetric Flow Limit Triggered: {is_volumetric}")

with open("verification_results.txt", "w") as f:
    f.write("\n".join(out))
