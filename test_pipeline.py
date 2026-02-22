"""
Full end-to-end pipeline test: logs in, starts simulation, checks data flows.
"""
import urllib.request, json, time, http.cookiejar

BASE = 'http://127.0.0.1:5000'
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

def get(url):
    r = opener.open(f'{BASE}{url}')
    return json.loads(r.read())

def post(url, payload):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(f'{BASE}{url}', data=data,
                                  headers={'Content-Type': 'application/json'})
    r = opener.open(req)
    return json.loads(r.read())

# Login
resp = post('/api/admin/login', {'username': 'admin', 'password': 'admin123'})
print(f"Login: {resp}")

# Start simulation
resp = post('/api/monitor/start', {'mode': 'simulation', 'pcap_file': 'pcaps/ddos.pcap'})
print(f"Start: {resp}")

# Poll 12 seconds
for i in range(12):
    time.sleep(1)
    s = get('/api/dashboard/stats')['data']
    t = get('/api/dashboard/traffic?minutes=2')['data']
    nonzero_pkts = sum(1 for p in t['packets'] if p > 0)
    last_pkts = t['packets'][-1] if t['packets'] else 'N/A'
    last_bytes = t['bytes'][-1] if t['bytes'] else 'N/A'
    print(f"  t+{i+1:02d}s | {s['network_status']} flows={s['active_flows']} threat={s['threat_score']:.3f} | traffic_pts={len(t['timestamps'])} nonzero_pkts={nonzero_pkts} last_pkt={last_pkts} last_byte={last_bytes}")

# Stop
resp = post('/api/monitor/stop', {})
print(f"Stop: {resp}")
