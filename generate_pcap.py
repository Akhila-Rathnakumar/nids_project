from scapy.all import Ether, IP, TCP, wrpcap
import time

def generate_ddos_pcap(filename):
    print(f"Generating synthetic DDoS pcap: {filename}")
    packets = []
    
    # 1. Normal Traffic warmup (few packets to set state)
    for i in range(10):
        pkt = Ether()/IP(src=f"192.168.1.{i%5+50}", dst="10.216.146.5")/TCP(sport=10000+i, dport=80, flags="S")
        pkt.time = time.time() - 20 + i*0.1
        packets.append(pkt)
        
    # 2. Huge SYN Flood from a specific Malicious IP to trigger DDOS
    malicious_ip = "45.33.12.99"
    print(f"Simulating heavy attack from {malicious_ip}...")
    for i in range(1500):
        # We vary the source port to simulate a real flood creating many flows
        pkt = Ether()/IP(src=malicious_ip, dst="10.216.146.5")/TCP(sport=1024 + (i%60000), dport=443, flags="S")
        pkt.time = time.time() - 10 + i*0.001  # Very fast packets
        packets.append(pkt)

    wrpcap(filename, packets)
    print(f"Generated {len(packets)} packets in {filename}")

if __name__ == "__main__":
    generate_ddos_pcap("test_attack.pcap")
