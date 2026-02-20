from scapy.all import IP, TCP, Ether, wrpcap, Raw
import random
import time

def generate_master_pcap(filename="pcaps/master_test.pcap"):
    packets = []
    target_server = "192.168.1.100"
    
    print(f"🛠️ Generating Master Test PCAP: {filename}")

    # --- PHASE 1: NORMAL TRAFFIC (5 Seconds) ---
    print("  -> Phase 1: Benign flows...")
    for i in range(10):
        src = f"192.168.1.{random.randint(10, 50)}"
        sport = random.randint(1024, 65535)
        # Flow: 3-way handshake + small data
        packets.append(Ether()/IP(src=src, dst=target_server)/TCP(sport=sport, dport=80, flags="S"))
        packets.append(Ether()/IP(src=target_server, dst=src)/TCP(sport=80, dport=sport, flags="SA"))
        packets.append(Ether()/IP(src=src, dst=target_server)/TCP(sport=sport, dport=80, flags="A"))
        packets.append(Ether()/IP(src=src, dst=target_server)/TCP(sport=sport, dport=80, flags="PA")/Raw(load="Normal Request Data"))

    # --- PHASE 2: SPECIALIST THREAT (Port Scan) ---
    print("  -> Phase 2: Reconnaissance (Port Scan)...")
    attacker_ip = "10.0.0.5"
    for port in range(20, 70): # 50 ports
        packets.append(Ether()/IP(src=attacker_ip, dst=target_server)/TCP(sport=random.randint(1024, 65535), dport=port, flags="S"))

    # --- PHASE 3: DDOS ATTACK (Specialist Confirmation) ---
    print("  -> Phase 3: DDoS Header Flood (High Fan-in)...")
    for i in range(200): # 200 unique bot IPs
        bot_ip = f"172.16.0.{i}"
        packets.append(Ether()/IP(src=bot_ip, dst=target_server)/TCP(sport=random.randint(1024, 65535), dport=80, flags="S"))

    # Save to file
    wrpcap(filename, packets)
    print(f"✅ Success: {len(packets)} packets saved to {filename}")

if __name__ == "__main__":
    generate_master_pcap()
