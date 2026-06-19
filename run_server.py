#!/usr/bin/env python3
"""
Vulnerable Flask REST API — Standalone Server

Run this in a separate terminal before running the detection agent.

Usage:
    python run_server.py
    python run_server.py --host 127.0.0.1 --port 5001
"""

import sys
import os
import argparse

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vulnerable_app.database import init_db
from vulnerable_app.app import app


def main():
    parser = argparse.ArgumentParser(description="Vulnerable SQLi Test Server")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind to (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5001, help="Port to listen on (default: 5001)")
    args = parser.parse_args()

    # Initialize database
    init_db()

    print()
    print("=" * 60)
    print("  VULNERABLE SQL INJECTION TEST SERVER")
    print("  WARNING: INTENTIONALLY INSECURE - DO NOT DEPLOY")
    print("=" * 60)
    print(f"  Host:      {args.host}")
    print(f"  Port:      {args.port}")
    print(f"  URL:       http://{args.host}:{args.port}")
    print(f"  Endpoints: 16 vulnerable REST endpoints")
    print("=" * 60)
    print()
    print("  Start the detection agent in another terminal:")
    print(f"    python run_agent.py --target http://{args.host}:{args.port}")
    print()

    app.run(host=args.host, port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[*] Server stopped.")
        sys.exit(0)
