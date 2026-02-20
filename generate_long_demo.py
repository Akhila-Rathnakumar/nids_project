from scapy.all import IP, TCP, UDP, DNS, DNSQR, Ether, wrpcap, Raw
import random
import time

def generate_long_scenario(filename="pcaps/final_viva_demo.pcap"):
    packets = []
    target_server = "192.168.1.100"
    start_ts = time.time()
    
    print(f"🎬 Creating 5-Minute Scenario: {filename}")

    # Helper to add packet with timestamp
    def add_pkt(pkt, delay):
        nonlocal start_ts
        start_ts += delay
        pkt.time = start_ts
        packets.append(pkt)

    # --- PHASE 1: Baseline (0-120s) ---
    print("  -> Phase 1: 2 Minutes of Benign Baseline...")
    for _ in range(60):
        src = f"192.168.1.{random.randint(10, 50)}"
        sport = random.randint(1024, 65535)
        # Web traffic (Intermittent)
        add_pkt(Ether()/IP(src=src, dst=target_server)/TCP(sport=sport, dport=80, flags="S"), 1.0)
        add_pkt(Ether()/IP(src=target_server, dst=src)/TCP(sport=80, dport=sport, flags="SA"), 0.01)
        add_pkt(Ether()/IP(src=src, dst=target_server)/TCP(sport=sport, dport=80, flags="A"), 0.01)
        # Random DNS lookup
        add_pkt(Ether()/IP(src=src, dst="8.8.8.8")/UDP(sport=53, dport=53)/DNS(rd=1, qd=DNSQR(qname="google.com")), 1.0)

    # --- PHASE 2: Specialist Threat (120-150s) ---
    print("  -> Phase 2: 30s Reconnaissance Scan...")
    attacker_ip = "10.0.0.5"
    for port in range(20, 120): # Scan 100 ports
        add_pkt(Ether()/IP(src=attacker_ip, dst=target_server)/TCP(sport=random.randint(1024, 65535), dport=port, flags="S"), 0.3)

    # --- PHASE 3: DDoS Attack (150-210s) ---
    print("  -> Phase 3: 60s DDoS SYN Flood (Distributed)...")
    for i in range(1000): # High frequency
        bot_ip = f"172.16.{random.randint(0,255)}.{random.randint(0,255)}"
        add_pkt(Ether()/IP(src=bot_ip, dst=target_server)/TCP(sport=random.randint(1024, 65535), dport=80, flags="S"), 0.06)

    # --- PHASE 4: Recovery (210-300s) ---
    print("  -> Phase 4: 90s Recovery & Baseline Return...")
    for _ in range(45):
        src = f"192.168.1.{random.randint(10, 50)}"
        add_pkt(Ether()/IP(src=src, dst=target_server)/TCP(sport=random.randint(1024, 65535), dport=80, flags="S"), 2.0)

    # Save to file
    wrpcap(filename, packets)
    print("\n✅ SUCCESS: 5-Minute Scenario saved.")
    print(f"📦 Total Packets: {len(packets)}")

if __name__ == "__main__":
    generate_long_scenario()
