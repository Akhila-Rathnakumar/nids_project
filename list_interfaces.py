from scapy.all import IFACES
import json

interfaces = []

try:
    for key, iface in IFACES.data.items():
        info = {
            "key": str(key),
            "name": getattr(iface, 'name', 'N/A'),
            "description": getattr(iface, 'description', 'N/A'),
            "guid": getattr(iface, 'guid', 'N/A'),
            "ip": getattr(iface, 'ip', 'N/A'),
            "str": str(iface)
        }
        interfaces.append(info)
except Exception as e:
    print(f"Error: {e}")

print(json.dumps(interfaces, indent=4))
