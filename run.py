"""
IDS Launcher
Starts the Python backend and opens the dashboard in the default browser.
"""

import subprocess
import sys
import os
import time
import webbrowser
import signal


def main():
    project_root = os.path.dirname(os.path.abspath(__file__))
    backend_dir = os.path.join(project_root, "backend")
    frontend_dir = os.path.join(project_root, "frontend")
    dashboard_path = os.path.join(frontend_dir, "index.html")

    # Parse optional args
    processors = 4
    rate = 50
    port = 8765

    for i, arg in enumerate(sys.argv[1:], 1):
        if arg in ("-p", "--processors") and i < len(sys.argv):
            try:
                processors = int(sys.argv[i + 1])
            except (ValueError, IndexError):
                pass
        elif arg in ("-r", "--rate") and i < len(sys.argv):
            try:
                rate = int(sys.argv[i + 1])
            except (ValueError, IndexError):
                pass

    print("=" * 60)
    print("  Real-Time Intrusion Detection System")
    print("=" * 60)
    print(f"  Processors : {processors}")
    print(f"  Packet Rate: {rate}/s")
    print(f"  WS Port    : {port}")
    print(f"  Dashboard  : {dashboard_path}")
    print("=" * 60)

    # Start backend
    engine_script = os.path.join(backend_dir, "ids_engine.py")
    cmd = [
        sys.executable, engine_script,
        "-p", str(processors),
        "-r", str(rate),
        "--port", str(port),
    ]

    print("\n[LAUNCHER] Starting IDS Engine...")
    process = subprocess.Popen(cmd, cwd=backend_dir)

    # Wait a moment for the WebSocket server to start
    time.sleep(2)

    # Open dashboard in browser
    dashboard_url = f"file:///{dashboard_path.replace(os.sep, '/')}"
    print(f"[LAUNCHER] Opening dashboard: {dashboard_url}")
    webbrowser.open(dashboard_url)

    print("[LAUNCHER] System is running. Press Ctrl+C to stop.\n")

    try:
        process.wait()
    except KeyboardInterrupt:
        print("\n[LAUNCHER] Shutting down...")
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
        print("[LAUNCHER] Stopped.")


if __name__ == "__main__":
    main()
