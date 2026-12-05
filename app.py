#!/usr/bin/env python3
"""Entry point: python app.py

Starts the dashboard on http://127.0.0.1:5000 by default.
Live capture needs root/administrator rights (CAP_NET_RAW on Linux,
Npcap on Windows). See README.md.
"""
from nta.app import main

if __name__ == "__main__":
    main()
