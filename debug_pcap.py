# debug_pcap.py
import sys
import os
# Add project root to path to allow for relative imports
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from capture.gateway_sniffer import replay_pcap

if __name__ == '__main__':
    pcap_file = 'pcaps/synflood.pcap'
    print(f"--- Starting debug simulation for: {pcap_file} ---")
    if not os.path.exists(pcap_file):
        print(f"[ERROR] Pcap file not found at: {pcap_file}")
    else:
        # The replay_pcap function contains all the print statements we need
        replay_pcap(pcap_file)
    print("--- Debug simulation finished ---")
