import time
from collections import defaultdict, deque

# sliding window (seconds)
AGG_WINDOW_SEC = 2.0

# how many flows in window → DDoS candidate
DDOS_FLOW_THRESHOLD = 50

# dst_ip → timestamps of flows
agg_flows = defaultdict(lambda: deque())

def update_aggregate(flow):
    """Update aggregate flow count for destination"""
    try:
        dst = flow.get("dst_ip")
        if not dst:
            return
        now = time.time()
        q = agg_flows[dst]
        q.append(now)

        # Clean old entries
        while q and (now - q[0]) > AGG_WINDOW_SEC:
            q.popleft()
    except Exception as e:
        print(f"Aggregate update error: {e}")

def get_aggregate(dst_ip):
    """Get current aggregate stats for IP"""
    q = agg_flows.get(dst_ip, deque())
    return {
        "flow_count": len(q),
        "window": AGG_WINDOW_SEC
    }

def is_ddos_by_flow_count(dst_ip):
    """Check if destination is under DDoS by flow volume"""
    agg = get_aggregate(dst_ip)
    return agg["flow_count"] >= DDOS_FLOW_THRESHOLD, agg