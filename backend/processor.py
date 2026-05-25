"""
Processor (Consumer Worker)
Runs as a separate multiprocessing.Process.
Consumes packets from the shared queue, runs detection algorithms,
and reports stats + alerts via the results queue.
"""

import multiprocessing
import json
import re
import time
from collections import defaultdict
from datetime import datetime


# --- Detection Thresholds ---
DDOS_THRESHOLD_PPS = 20        # packets/sec from same IP
DDOS_WINDOW_SECONDS = 3        # sliding window
BRUTEFORCE_THRESHOLD = 5       # login attempts from same IP
BRUTEFORCE_WINDOW_SECONDS = 10 # sliding window

# --- Malicious Signature Patterns ---
SIGNATURE_PATTERNS = [
    re.compile(r"(?i)(union\s+select|select\s+\*\s+from|drop\s+table|or\s+1\s*=\s*1)"),
    re.compile(r"(?i)(rm\s+-rf|cmd\.exe|wget\s+http|eval\(base64)"),
    re.compile(r"(?i)(<script>|\.\.\/\.\.\/|etc\/passwd)"),
]


class DetectionEngine:
    """Stateful detection engine for a single processor."""

    def __init__(self, processor_id):
        self.processor_id = processor_id
        # DDoS tracking: src_ip -> list of timestamps
        self.ip_request_times = defaultdict(list)
        # Brute force tracking: src_ip -> list of timestamps
        self.login_attempt_times = defaultdict(list)

    def _cleanup_window(self, timestamps, window_seconds):
        """Remove timestamps outside the sliding window."""
        cutoff = time.time() - window_seconds
        return [t for t in timestamps if t > cutoff]

    def detect_ddos(self, packet):
        """Detect DDoS: high request rate from same source IP."""
        src_ip = packet["src_ip"]
        now = time.time()

        self.ip_request_times[src_ip].append(now)
        self.ip_request_times[src_ip] = self._cleanup_window(
            self.ip_request_times[src_ip], DDOS_WINDOW_SECONDS
        )

        rate = len(self.ip_request_times[src_ip]) / DDOS_WINDOW_SECONDS
        if rate > DDOS_THRESHOLD_PPS:
            return {
                "type": "DDoS",
                "severity": "critical",
                "src_ip": src_ip,
                "dst_ip": packet["dst_ip"],
                "message": f"High request rate detected: {rate:.0f} req/s from {src_ip}",
                "processor_id": self.processor_id,
                "timestamp": datetime.now().isoformat(),
            }
        return None

    def detect_bruteforce(self, packet):
        """Detect brute force: repeated login attempts from same IP."""
        payload = packet.get("payload", "")
        port = packet.get("port", 0)

        # Check if this looks like a login attempt
        is_login = ("LOGIN" in payload.upper() or port in [22, 3389, 21])
        if not is_login:
            return None

        src_ip = packet["src_ip"]
        now = time.time()

        self.login_attempt_times[src_ip].append(now)
        self.login_attempt_times[src_ip] = self._cleanup_window(
            self.login_attempt_times[src_ip], BRUTEFORCE_WINDOW_SECONDS
        )

        attempt_count = len(self.login_attempt_times[src_ip])
        if attempt_count >= BRUTEFORCE_THRESHOLD:
            return {
                "type": "Brute Force",
                "severity": "high",
                "src_ip": src_ip,
                "dst_ip": packet["dst_ip"],
                "message": f"Repeated login attempts: {attempt_count} tries in {BRUTEFORCE_WINDOW_SECONDS}s from {src_ip}",
                "processor_id": self.processor_id,
                "timestamp": datetime.now().isoformat(),
            }
        return None

    def detect_signature(self, packet):
        """Detect malicious payloads via signature matching."""
        payload = packet.get("payload", "")
        if not payload:
            return None

        for pattern in SIGNATURE_PATTERNS:
            if pattern.search(payload):
                return {
                    "type": "Signature Match",
                    "severity": "high",
                    "src_ip": packet["src_ip"],
                    "dst_ip": packet["dst_ip"],
                    "message": f"Malicious payload detected: \"{payload[:60]}\" from {packet['src_ip']}",
                    "processor_id": self.processor_id,
                    "timestamp": datetime.now().isoformat(),
                }
        return None

    def analyze(self, packet):
        """Run all detection algorithms on a packet. Returns list of alerts."""
        alerts = []
        for detector in [self.detect_ddos, self.detect_bruteforce, self.detect_signature]:
            result = detector(packet)
            if result:
                alerts.append(result)
        return alerts


def processor_worker(
    processor_id,
    packet_queue,
    results_queue,
    stop_event,
    stats_dict,
    stats_lock,
):
    """
    Main consumer loop. Runs as a multiprocessing.Process.

    Args:
        processor_id: Unique integer ID for this processor
        packet_queue: multiprocessing.Queue to consume packets from
        results_queue: multiprocessing.Queue to push alerts into
        stop_event: multiprocessing.Event — signals graceful shutdown
        stats_dict: multiprocessing.Manager().dict() for shared stats
        stats_lock: multiprocessing.Lock() for safe stats updates
    """
    engine = DetectionEngine(processor_id)

    packets_processed = 0
    alerts_generated = 0
    attacks_prevented = 0
    recent_timestamps = []  # For packets/sec calculation

    while not stop_event.is_set():
        try:
            # Pull a packet from the queue (with timeout to check stop_event)
            raw_packet = packet_queue.get(timeout=0.5)
            packet = json.loads(raw_packet)
        except Exception:
            # Queue empty or timeout — update stats and continue
            _update_stats(
                stats_dict, stats_lock, processor_id,
                packets_processed, alerts_generated, attacks_prevented,
                recent_timestamps
            )
            continue

        # Process the packet
        packets_processed += 1
        now = time.time()
        recent_timestamps.append(now)

        # Keep only last 3 seconds for PPS calculation
        recent_timestamps = [t for t in recent_timestamps if now - t <= 3.0]

        # Run detection
        alerts = engine.analyze(packet)
        if alerts:
            alerts_generated += len(alerts)
            attacks_prevented += len(alerts)
            for alert in alerts:
                results_queue.put(json.dumps({
                    "type": "alert",
                    "data": alert,
                }))

        # Push processed packet info
        results_queue.put(json.dumps({
            "type": "packet",
            "data": {
                "src_ip": packet["src_ip"],
                "dst_ip": packet["dst_ip"],
                "protocol": packet["protocol"],
                "size": packet["size"],
                "timestamp": packet["timestamp"],
                "processor_id": processor_id,
            },
        }))

        # Update shared stats periodically (every 10 packets)
        if packets_processed % 10 == 0:
            _update_stats(
                stats_dict, stats_lock, processor_id,
                packets_processed, alerts_generated, attacks_prevented,
                recent_timestamps
            )

    # Final stats update on shutdown
    _update_stats(
        stats_dict, stats_lock, processor_id,
        packets_processed, alerts_generated, attacks_prevented,
        recent_timestamps
    )


def _update_stats(stats_dict, stats_lock, processor_id,
                   packets_processed, alerts_generated, attacks_prevented,
                   recent_timestamps):
    """Update the shared stats dictionary safely."""
    now = time.time()
    pps = len([t for t in recent_timestamps if now - t <= 3.0]) / 3.0

    with stats_lock:
        stats_dict[str(processor_id)] = {
            "id": processor_id,
            "packets_processed": packets_processed,
            "alerts": alerts_generated,
            "prevented": attacks_prevented,
            "load_pps": round(pps, 1),
            "status": "active",
        }
