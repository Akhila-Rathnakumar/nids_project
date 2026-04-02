"""
engine_history.py — In-memory rolling time-series for ENGINE_STATE snapshots.

Stores up to MAX_POINTS snapshots (1 per second). Used by the /api/dashboard/traffic
endpoint to serve real, live rolling chart data without requiring a running DB writer.
"""

import time
import threading
from collections import deque

MAX_POINTS = 1800  # retain up to 30 minutes of timeline data

_history = deque(maxlen=MAX_POINTS)
_lock = threading.Lock()
_started = False


def record_snapshot(engine_state: dict):
    """Append a timestamped snapshot of key ENGINE_STATE metrics."""
    snapshot = {
        "recorded_at": time.time(),
        "ts": time.strftime("%H:%M:%S"),
        "packets": engine_state.get("total_packets", 0),
        "bytes": engine_state.get("total_bytes", 0),
        "threat": float(engine_state.get("threat_score", 0.0)),
        "ddos": float(engine_state.get("ddos_score", 0.0)),
    }
    with _lock:
        _history.append(snapshot)


def get_history(window_seconds: int = 60):
    """Return up to the last window_seconds snapshots as chart-ready arrays.
    
    Packets and bytes are returned as per-second deltas (rates), not cumulative totals.
    Threat probability is returned as the raw value (0.0 - 1.0).
    """
    with _lock:
        cutoff = time.time() - max(int(window_seconds), 1)
        snapshots = [snapshot for snapshot in _history if snapshot.get("recorded_at", 0) >= cutoff]

    if not snapshots:
        return {"timestamps": [], "packets": [], "bytes": [], "threat_probability": []}

    timestamps = [s["ts"] for s in snapshots]
    threat = [s["threat"] for s in snapshots]

    # Convert cumulative counters to per-second deltas
    packets = []
    bytes_ = []
    for i, s in enumerate(snapshots):
        if i == 0:
            packets.append(0)
            bytes_.append(0)
        else:
            pkt_delta = max(0, s["packets"] - snapshots[i - 1]["packets"])
            byte_delta = max(0, s["bytes"] - snapshots[i - 1]["bytes"])
            packets.append(pkt_delta)
            bytes_.append(byte_delta)

    return {
        "timestamps": timestamps,
        "packets": packets,
        "bytes": bytes_,
        "threat_probability": threat,
    }


def clear_history():
    with _lock:
        _history.clear()


def start_recorder(engine_state_ref: dict):
    """Start a background thread that records snapshots every second. Safe to call multiple times."""
    global _started
    if _started:
        return
    _started = True

    def _loop():
        while True:
            try:
                record_snapshot(engine_state_ref)
            except Exception:
                pass
            time.sleep(1)

    t = threading.Thread(target=_loop, daemon=True, name="engine-history-recorder")
    t.start()
