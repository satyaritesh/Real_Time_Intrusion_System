# Real-Time Intrusion Detection System (IDS)

A parallel/distributed processing intrusion detection system with a live web dashboard. Simulates network traffic, detects attacks using multi-process workers, and visualizes processor-level workload distribution in real-time.

## Architecture

```
Packet Generator (Producer)  →  Shared Queue  →  Processor Workers (Consumers)
                                                         ↓
                                                   Results Queue
                                                         ↓
                                               WebSocket Server (asyncio)
                                                         ↓
                                                  Web Dashboard (HTML/JS)
```

## Features

- **Simulated Network Traffic** — Continuous packet generation with realistic IPs, protocols, and payloads
- **Attack Simulation** — DDoS bursts, brute force login attempts, malicious payload signatures
- **True Parallel Processing** — Python `multiprocessing` with configurable worker count (1–16)
- **Three Detection Engines** — DDoS (rate limiting), Brute Force (login tracking), Signature Matching (regex)
- **Real-Time Dashboard** — WebSocket-powered live updates every 200ms
- **Per-Processor Stats** — Packets scanned, alerts, attacks prevented, current load (pkt/s)
- **Live Visualizations** — Bar chart (packets/processor), doughnut chart (load distribution)
- **Alert Log** — Color-coded alerts with processor attribution and suspicious IP highlighting
- **Runtime Controls** — Adjust processor count, toggle attacks, reset stats — all from the dashboard

## Quick Start

### Prerequisites

- Python 3.8+
- A modern web browser (Chrome, Firefox, Edge)

### Install Dependencies

```bash
pip install -r backend/requirements.txt
```

### Run

```bash
python run.py
```

This starts the backend and opens the dashboard automatically.

### Options

```bash
python run.py -p 8         # Start with 8 processors
python run.py -r 100       # Generate 100 packets/sec
```

### Manual Start (Advanced)

```bash
# Terminal 1: Start backend
cd backend
python ids_engine.py -p 4 -r 50

# Terminal 2: Open dashboard
# Open frontend/index.html in your browser
```

## Project Structure

```
Real_Time_Intrusion_System/
├── backend/
│   ├── packet_generator.py   # Producer — simulates network traffic
│   ├── processor.py          # Consumer — detection worker process  
│   ├── ids_engine.py         # Orchestrator — queue + WebSocket server
│   └── requirements.txt      # Python dependencies
├── frontend/
│   ├── index.html            # Dashboard page
│   ├── styles.css            # Dark-theme premium styles
│   └── app.js                # WebSocket client + Chart.js visualization
├── run.py                    # Launcher script
└── README.md                 # This file
```

## Detection Algorithms

| Attack Type | Method | Threshold |
|---|---|---|
| DDoS | Sliding window rate detection per source IP | >20 req/s in 3s window |
| Brute Force | Login attempt counter per source IP | ≥5 attempts in 10s window |
| Signature Match | Regex against known malicious patterns | SQL injection, shell commands, XSS |

## Dashboard Controls

- **Processor Count** — Dropdown to change active workers (1/2/4/8/16)
- **Attacks ON/OFF** — Toggle attack simulation
- **Reset** — Reset all stats and restart workers

## Tech Stack

- **Backend**: Python 3, `multiprocessing`, `asyncio`, `websockets`
- **Frontend**: HTML5, CSS3, Vanilla JS, Chart.js
- **Communication**: WebSocket (ws://localhost:8765)
