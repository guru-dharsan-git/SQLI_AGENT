#!/usr/bin/env python3
"""
SQL Injection Detection Agent - Quick Start Script

Convenience script that:
  1. Starts the vulnerable server as a separate background process
  2. Waits for it to be ready
  3. Runs the detection agent against it
  4. Stops the server when done

For manual control, run each component separately:
  Terminal 1:  python run_server.py
  Terminal 2:  python run_agent.py --target http://127.0.0.1:5001
"""

import sys
import os
import subprocess
import time
import requests

HOST = "127.0.0.1"
PORT = 5001
BASE_URL = f"http://{HOST}:{PORT}"


def wait_for_server(url, timeout=30):
    """Wait for the server to start accepting connections."""
    for _ in range(timeout * 2):
        try:
            resp = requests.get(url, timeout=2)
            if resp.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def main():
    print()
    print("=" * 62)
    print("  SQL INJECTION DETECTION AGENT - FULL SCAN")
    print("=" * 62)
    print()

    # Step 1: Start the vulnerable server as a separate process
    print("[*] Starting vulnerable server as a separate process...")
    server_proc = subprocess.Popen(
        [sys.executable, "run_server.py", "--host", HOST, "--port", str(PORT)],
        cwd=os.path.dirname(os.path.abspath(__file__)),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    print(f"[*] Server process started (PID: {server_proc.pid})")
    print(f"[*] Waiting for server at {BASE_URL}...")

    if not wait_for_server(BASE_URL):
        print("[!] ERROR: Server did not start within timeout.")
        server_proc.terminate()
        sys.exit(1)

    print(f"[+] Server is ready at {BASE_URL}")
    print()

    # Step 2: Run the detection agent as a separate process
    print("[*] Starting detection agent as a separate process...")
    print()

    agent_result = subprocess.run(
        [sys.executable, "run_agent.py", "--target", BASE_URL],
        cwd=os.path.dirname(os.path.abspath(__file__)),
    )

    # Step 3: Stop the server
    print("\n[*] Stopping vulnerable server...")
    server_proc.terminate()
    try:
        server_proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        server_proc.kill()
    print("[+] Server stopped.")

    return agent_result.returncode


if __name__ == "__main__":
    try:
        code = main()
        sys.exit(code)
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(130)
