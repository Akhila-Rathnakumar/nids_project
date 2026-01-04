import time
from collections import defaultdict, deque

# sliding window (seconds)
AGG_WINDOW_SEC = 2.0

# how many flows in window → DDoS candidate
DDOS_FLOW_THRESHOLD = 50

# dst_ip → timestamps of flows
agg_flows = defaultdict(lambda: deque())


def update_aggregate(flow):
    dst = flow["dst_ip"]
    now = time.time()

    q = agg_flows[dst]
    q.append(now)

    # remove old entries
    while q and (now - q[0]) > AGG_WINDOW_SEC:
        q.popleft()


def get_aggregate(dst_ip):
    q = agg_flows.get(dst_ip, deque())
    return {
        "flow_count": len(q),
        "window": AGG_WINDOW_SEC
    }


def is_ddos_by_flow_count(dst_ip):
    agg = get_aggregate(dst_ip)
    return agg["flow_count"] >= DDOS_FLOW_THRESHOLD, agg


def reset_aggregates():
    agg_flows.clear()