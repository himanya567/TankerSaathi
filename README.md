# TankerSaathi — *Arrakis Pulse* (Dunesday Track 2)

> **One button, and water reaches who needs it first.**

**TankerSaathi** is a 100% client-side, zero-backend water tanker dispatch, integrity verification, and leak-trace simulation built with **pure HTML, CSS, and JavaScript** — ready to run offline or host directly on GitHub Pages.

## Live Theme Toggle: Civic ↔ Dune (*Arrakis Pulse*)

Flip the **Skin** toggle in the header to switch effortlessly between urban civic water dispatch (`Seelampur Block A`, `City Hospital Ward`, `Tanker T-01`) and the **Arrakis Pulse** desert survival protocol (`Sietch Tabr`, `Imperial Med-Bay`, `Water Carrier WC-01`, `Sandworm Blocks`).

| Track 2 Focus Area | How TankerSaathi Implements It |
| :--- | :--- |
| **Predictive Analytics** | 15-min integrated shortage forecasting combining diurnal peaks, school hours (`+0.25×`), and Heatwave surge (`1.35×`). |
| **Resource Optimization** | Binary Max-Heap priority queue with **uncapped wait aging (`0.45/min`)**, **automatic `+35 SLA` escalation at 120 min**, **multi-tanker split dispatch**, partial fill math, and depot refill routing. |
| **Pathfinding Algorithms** | Time-weighted constrained **Dijkstra** supporting `Open → Slow (2×) → Blocked` road cycling and narrow-lane capacity restrictions (`≤10k L`). |
| **Data Security & Integrity** | `HashMap` **One Home, One Request** deduplication, burn-rate anomaly & leak detection, **OTP TTL (`45m`) + 3-try lockout + replay blocking**, Backup Verifier fallback, Ghost Tanker detection, and a synchronous **FIPS 180-4 SHA-256 hash-chained audit log** with tamper simulation. |
| **Interactive Simulations** | Live auto-play/pause simulation, clickable SVG road network, basic feature-phone IVR (`EN / हिन्दी` + optional browser voice), **Naive FCFS vs. TankerSaathi** benchmark across 3 crisis scripts, and **JalRakshak** upstream/downstream BFS leak tracing wired directly to the live fleet. |

## Core Features

- **Basic Phone Keypad IVR:** Press `1` (Finished), `2` (Low), `3` (Confirm delivery with 4-digit OTP), or `9` (Undo mistaken report within `10 min`). Supports **EN / हिन्दी** text and optional browser `speechSynthesis` voice readout.
- **Unregistered Caller Fallback:** Unknown phones file provisional landmark-checked requests instead of being dropped or blindly trusted.
- **Multi-Tanker Split Dispatch:** Large tanks (e.g., `24,000 L` Hospital Ward) accept multiple simultaneous tankers, each tracked with independent load math and hardened OTPs.
- **Deterministic Benchmark:** Compares **Naive FCFS** against **TankerSaathi** on identical event streams (*Heatwave Surge*, *Hospital + Road Block*, *Spam + Leak + Ghost Tanker*).
- **Offline Persistence:** Automatically saves state, flags, road conditions, preferences, and the hash chain in `localStorage`.

## Run Locally

Open `index.html` directly in any browser — no build step, no server, and zero external CDN dependencies.

```bash
python3 -m http.server 4178
# then open http://localhost:4178
```

## Run with Python Backend (FastAPI + SQLite, No Login)

For shared SQLite persistence across multiple open tabs/phones (plus interactive Swagger API docs at `/docs`):

```bash
pip install -r backend/requirements.txt
python3 -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
# App: http://127.0.0.1:8000/
# Interactive API docs: http://127.0.0.1:8000/docs
```

Run the automated backend test suite:

```bash
python3 -m unittest backend/test_api.py
```

When hosted on GitHub Pages without a backend running, the frontend automatically runs offline via `localStorage` with zero errors.

## 3-Minute Demo Flow

1. **Keypad & Dedup:** Click **1-Home Dedup** (`HH-101` blocks duplicate call from phone 2), then **False Empty** and **Leak Spike**.
2. **Smart Priority & Split Dispatch:** Click **Split Fill Z2** (Hospital receives multiple tankers), notice **`Z4`** SLA-escalated in **Queue**, and click **▶ Auto-Play**.
3. **Constrained Routing:** Click any road edge on the map to cycle `Slow 2×` → `Blocked` and watch **Dijkstra** reroute tankers (or click **`Dijkstra`** chip to inspect).
4. **Security & Integrity:** Trigger **Ghost Tanker** / **OTP Lockout**, open **Alerts**, click **Simulate Tamper → Verify Chain** to catch the exact altered SHA-256 entry index, then **Restore Log**.
5. **Proof of Impact:** Switch to **Benchmark** to show hospital wait, km saved, wasted dispatches blocked, and ghost deliveries caught vs. naive FCFS.
6. **Leak Fallback (`Leak Trace`):** Click **Run 3-Home Demo**, see `North Pipe` blink red and downstream homes `H4/H5` warned, close **Valve V1**, and dispatch a real idle tanker.

## Future Scalability (Backend Path)

Because all state transitions are already isolated in clean pure-JS functions inside `app.js`, swapping in a production stack requires zero redesign:
- **IVR Gateway:** Exotel / Twilio missed-call webhook → `pressKeypad()` equivalent API
- **Data Layer:** PostgreSQL + PostGIS (real ward polygons & road graphs via OSRM)
- **Ledger Integrity:** Append-only audit table mirroring the exact `prevHash → SHA-256` entry format
