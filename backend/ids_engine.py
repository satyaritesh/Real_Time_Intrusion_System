"""
IDS Engine (Orchestrator)
Manages the producer, consumer workers, and WebSocket server.
Aggregates stats and broadcasts real-time updates to the dashboard.
"""

import asyncio
import json
import multiprocessing
import time
import signal
import sys
import os
from collections import deque
from datetime import datetime

# Add parent dir so we can run from project root
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from packet_generator import packet_generator_process
from processor import processor_worker

try:
    import websockets
    import websockets.asyncio.server
except ImportError:
    print("ERROR: websockets package not found. Install with: pip install websockets>=12.0")
    sys.exit(1)


class IDSEngine:
    """Main orchestrator for the Intrusion Detection System."""

    def __init__(self, num_processors=4, packet_rate=50):
        self.num_processors = num_processors
        self.packet_rate = packet_rate

        # Multiprocessing primitives
        self.manager = multiprocessing.Manager()
        self.packet_queue = multiprocessing.Queue(maxsize=5000)
        self.results_queue = multiprocessing.Queue(maxsize=10000)
        self.stop_event = multiprocessing.Event()
        self.attack_enabled = multiprocessing.Value('b', True)  # Attacks ON by default
        self.stats_dict = self.manager.dict()
        self.stats_lock = multiprocessing.Lock()

        # Process references
        self.generator_process = None
        self.worker_processes = []

        # Recent data buffers for dashboard
        self.recent_packets = deque(maxlen=50)
        self.recent_alerts = deque(maxlen=50)

        # Global counters
        self.total_packets = 0
        self.total_alerts = 0
        self.total_attacks = 0
        self.start_time = None

        # Engine running state
        self.running = True

        # WebSocket clients
        self.ws_clients = set()

    def start_workers(self, num_processors=None):
        """Start the packet generator and N processor workers."""
        if num_processors is not None:
            self.num_processors = num_processors

        self.stop_event.clear()
        self.start_time = time.time()

        # Start packet generator
        self.generator_process = multiprocessing.Process(
            target=packet_generator_process,
            args=(self.packet_queue, self.attack_enabled, self.stop_event, self.packet_rate),
            daemon=True,
            name="PacketGenerator",
        )
        self.generator_process.start()
        print(f"[ENGINE] Packet generator started (PID: {self.generator_process.pid})")

        # Start processor workers
        for i in range(1, self.num_processors + 1):
            p = multiprocessing.Process(
                target=processor_worker,
                args=(i, self.packet_queue, self.results_queue,
                      self.stop_event, self.stats_dict, self.stats_lock),
                daemon=True,
                name=f"Processor-{i}",
            )
            p.start()
            self.worker_processes.append(p)
            print(f"[ENGINE] Processor {i} started (PID: {p.pid})")

    def stop_workers(self):
        """Gracefully stop all worker processes."""
        print("[ENGINE] Stopping all workers...")
        self.stop_event.set()

        # Wait for workers to finish
        for p in self.worker_processes:
            p.join(timeout=3)
            if p.is_alive():
                p.terminate()

        if self.generator_process and self.generator_process.is_alive():
            self.generator_process.join(timeout=3)
            if self.generator_process.is_alive():
                self.generator_process.terminate()

        self.worker_processes.clear()
        self.generator_process = None
        print("[ENGINE] All workers stopped.")

    def restart_with_new_count(self, new_count):
        """Restart workers with a new processor count."""
        print(f"[ENGINE] Restarting with {new_count} processors...")
        self.stop_workers()

        # Drain queues
        while not self.packet_queue.empty():
            try:
                self.packet_queue.get_nowait()
            except Exception:
                break
        while not self.results_queue.empty():
            try:
                self.results_queue.get_nowait()
            except Exception:
                break

        # Reset stats
        with self.stats_lock:
            for key in list(self.stats_dict.keys()):
                del self.stats_dict[key]

        self.total_packets = 0
        self.total_alerts = 0
        self.total_attacks = 0
        self.recent_packets.clear()
        self.recent_alerts.clear()

        self.start_workers(new_count)

    def drain_results(self):
        """Process all pending results from the results queue."""
        batch_count = 0
        max_batch = 200  # Process up to 200 results per drain cycle

        while batch_count < max_batch:
            try:
                raw = self.results_queue.get_nowait()
                result = json.loads(raw)
                batch_count += 1

                if result["type"] == "packet":
                    self.total_packets += 1
                    self.recent_packets.append(result["data"])
                elif result["type"] == "alert":
                    self.total_alerts += 1
                    self.total_attacks += 1
                    self.recent_alerts.append(result["data"])

            except Exception:
                break

    def get_dashboard_state(self):
        """Build the complete dashboard state as a JSON-serializable dict."""
        # Read processor stats
        with self.stats_lock:
            processor_stats = []
            for key in sorted(self.stats_dict.keys(), key=lambda x: int(x)):
                processor_stats.append(dict(self.stats_dict[key]))

        uptime = time.time() - self.start_time if self.start_time else 0

        return {
            "global": {
                "total_packets": self.total_packets,
                "total_alerts": self.total_alerts,
                "total_attacks": self.total_attacks,
                "uptime_seconds": round(uptime, 1),
                "num_processors": self.num_processors,
                "attack_mode": bool(self.attack_enabled.value),
                "queue_size": self.packet_queue.qsize(),
                "running": self.running,
            },
            "processors": processor_stats,
            "recent_packets": list(self.recent_packets)[-20:],
            "recent_alerts": list(self.recent_alerts)[-15:],
        }

    # --- WebSocket Server ---

    async def ws_handler(self, websocket):
        """Handle a single WebSocket client connection."""
        self.ws_clients.add(websocket)
        client_addr = websocket.remote_address
        print(f"[WS] Client connected: {client_addr}")

        try:
            async for message in websocket:
                try:
                    cmd = json.loads(message)
                    await self._handle_command(cmd)
                except json.JSONDecodeError:
                    pass
        except websockets.exceptions.ConnectionClosed:
            pass
        finally:
            self.ws_clients.discard(websocket)
            print(f"[WS] Client disconnected: {client_addr}")

    async def _handle_command(self, cmd):
        """Handle commands from the dashboard."""
        action = cmd.get("action")

        if action == "set_processors":
            count = int(cmd.get("count", 4))
            count = max(1, min(count, 16))
            self.restart_with_new_count(count)

        elif action == "toggle_attacks":
            self.attack_enabled.value = not self.attack_enabled.value
            print(f"[ENGINE] Attack mode: {'ON' if self.attack_enabled.value else 'OFF'}")

        elif action == "reset_stats":
            self.restart_with_new_count(self.num_processors)
            self.running = True

        elif action == "stop_engine":
            print("[ENGINE] Stop requested from dashboard.")
            self.stop_workers()
            self.running = False

        elif action == "start_engine":
            print("[ENGINE] Start requested from dashboard.")
            if not self.running:
                # Drain queues before restarting
                while not self.packet_queue.empty():
                    try:
                        self.packet_queue.get_nowait()
                    except Exception:
                        break
                while not self.results_queue.empty():
                    try:
                        self.results_queue.get_nowait()
                    except Exception:
                        break
                # Reset stats
                with self.stats_lock:
                    for key in list(self.stats_dict.keys()):
                        del self.stats_dict[key]
                self.total_packets = 0
                self.total_alerts = 0
                self.total_attacks = 0
                self.recent_packets.clear()
                self.recent_alerts.clear()
                self.start_workers()
                self.running = True

    async def broadcast_loop(self):
        """Periodically drain results and broadcast state to all clients."""
        while True:
            self.drain_results()

            if self.ws_clients:
                state = self.get_dashboard_state()
                message = json.dumps(state)
                # Broadcast to all connected clients
                disconnected = set()
                for ws in self.ws_clients:
                    try:
                        await ws.send(message)
                    except Exception:
                        disconnected.add(ws)
                self.ws_clients -= disconnected

            await asyncio.sleep(0.2)  # 200ms update interval

    async def run_server(self, host="0.0.0.0", port=8765):
        """Start the WebSocket server and broadcast loop."""
        self.start_workers()

        print(f"\n{'='*60}")
        print(f"  Real-Time Intrusion Detection System")
        print(f"  WebSocket server: ws://localhost:{port}")
        print(f"  Processors: {self.num_processors}")
        print(f"  Attack simulation: {'ON' if self.attack_enabled.value else 'OFF'}")
        print(f"{'='*60}\n")

        async with websockets.asyncio.server.serve(self.ws_handler, host, port):
            await self.broadcast_loop()


def main():
    """Entry point for the IDS engine."""
    import argparse

    parser = argparse.ArgumentParser(description="Real-Time IDS Engine")
    parser.add_argument("-p", "--processors", type=int, default=4,
                        help="Number of processor workers (default: 4)")
    parser.add_argument("-r", "--rate", type=int, default=50,
                        help="Packet generation rate per second (default: 50)")
    parser.add_argument("--port", type=int, default=8765,
                        help="WebSocket server port (default: 8765)")
    parser.add_argument("--host", type=str, default="0.0.0.0",
                        help="WebSocket server host (default: 0.0.0.0)")
    args = parser.parse_args()

    engine = IDSEngine(num_processors=args.processors, packet_rate=args.rate)

    # Handle Ctrl+C
    def signal_handler(sig, frame):
        print("\n[ENGINE] Shutting down...")
        engine.stop_workers()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    try:
        asyncio.run(engine.run_server(host=args.host, port=args.port))
    except KeyboardInterrupt:
        engine.stop_workers()


if __name__ == "__main__":
    # Required for Windows multiprocessing
    multiprocessing.freeze_support()
    main()
