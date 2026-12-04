# NetSentinel

**NetSentinel** is a real-time network intrusion detection and DDoS mitigation system featuring custom raw-byte protocol parsers, 5-tuple TCP flow tracking, rule-based + ML (Isolation Forest & Random Forest) detection, OS-agnostic firewall mitigation (`iptables`, `pfctl`, `eBPF/XDP`), Supabase persistence/auth/realtime, and an editorial Next.js 15 web console.

- **Live Demo:** https://net-sentinel-blond.vercel.app/

---

## Architecture (Local Live Capture vs. Cloud Replay Mode)

```mermaid
flowchart LR
    subgraph Local["Local Mode (docker compose up --build)"]
        ATK["Attacker Container<br/>(hping3, nmap, Scapy)"] -->|Attack Traffic| VIC["Victim Container<br/>(HTTP :80, UDP :9000)"]
        ENG["Sentinel Engine<br/>(libpcap/BPF + Custom Parsers)"] -->|Sniffs| VIC
        ENG -->|5-Tuple Flow + TCP FSM| DET["Detection Layer<br/>(6 Rules + RF & IsoForest)"]
        MIT["Firewall Abstraction<br/>(iptables / pfctl / XDP)"] -->|Drop Rule + TTL| VIC
    end

    subgraph Cloud["Cloud Replay Mode (PUBLIC_DEMO_MODE=true)"]
        PCAP["Recorded .pcap Files<br/>(benign + 6 attacks)"] -->|Paced Replay| API_C["FastAPI Backend (:8000)<br/>/healthz · /ws/live · 403 on writes"]
    end

    DET -->|Alert + Confidence| MIT
    ENG <-->|REST + 2Hz WS /ws/live| API["FastAPI Backend (:8000)"]
    API <-->|PostgREST + RLS| SB["Supabase (Postgres + Auth + Realtime)"]
    API_C <-->|WebSocket + REST| WEB["Next.js 15 Console (:3000)"]
    WEB <-->|WebSocket + REST| API
    WEB <-->|Auth + Realtime| SB
```

### Run It Locally With Live Capture
```bash
cp .env.example .env
make dev
```
*(For native macOS `libpcap` + `pfctl` anchor blocking without Docker: `make native-capture`.)*

---

## Quick Start

### 1. Prerequisites & Setup
```bash
./setup.sh
cp .env.example .env
```

### 2. Docker Compose (macOS Apple Silicon & Intel, Linux, Windows WSL2)
```bash
make dev
```
This starts all 5 containers (`victim`, `attacker`, `sentinel-engine`, `api`, `web`) on `172.28.0.0/16`:
- **Landing Page & 3D Storytelling:** http://localhost:3000
- **SOC Dashboard:** http://localhost:3000/dashboard
- **FastAPI Docs:** http://localhost:8000/docs

### 3. Local Supabase (Offline Mode)
```bash
supabase start
# Migrations in /supabase/migrations are applied automatically
```

### 4. Platform-Specific Notes
- **macOS (Apple Silicon & Intel):** Runs natively via Docker Desktop (`linux/arm64` / `linux/amd64`). For **native host capture** using macOS BPF devices and `pfctl` anchors (`com.netsentinel`), run:
  ```bash
  make native-capture
  ```
- **Linux:** Supports `iptables` (`NETSENTINEL` chain) and optional **eBPF/XDP** (`engine/netsentinel/mitigation/xdp/xdp_drop.c`).
- **Windows (WSL2):** Run inside WSL2 Ubuntu with Docker Desktop WSL2 backend enabled.

---

## How Each Attack Works (Protocol Level)

| Attack | Protocol Mechanism | Detection Signal |
| :--- | :--- | :--- |
| **SYN Flood** | Sends high-rate TCP `SYN` packets without completing the 3-way handshake, exhausting the server's half-open `SYN_RECEIVED` queue. | Sliding-window `SYN`-only rate + half-open TCP connection count. |
| **Port Scan** | Probes sequential destination ports (`TCP SYN`) to map open services. | Distinct `dst_port` count per `(src_ip, dst_ip)` within sliding window. |
| **ICMP Flood** | Floods target with `ICMP Echo Request (type=8)` packets to saturate bandwidth/CPU. | Sliding-window ICMP packet rate per `(src_ip, dst_ip)`. |
| **UDP Flood** | High-rate connectionless UDP datagrams targeting arbitrary ports (`9000`). | Sliding-window UDP datagram rate per `(src_ip, dst_ip)`. |
| **ARP Spoofing** | Broadcasts forged `ARP Reply (op=2)` frames claiming a different MAC address for an existing IP. | IP-to-MAC binding conflict table (`spa` resolves to new `sha`). |
| **DNS Amplification** | Sends small `ANY`/`TXT` DNS queries with spoofed source IP so oversized responses flood the victim. | Large UDP/53 response (`>= 512B`) or response/query byte ratio `>= 5.0x`. |

---

## Benchmarks

### 1. Real CIC-IDS2017 ML Evaluation (Temporal Day-Based Split)
- **Dataset:** Official CIC-IDS2017 `MachineLearningCVE` CSVs (all 8 files).
- **Split Strategy:** Trained strictly on **Monday–Wednesday** flows (`250,000` cleaned flows); evaluated on **Thursday–Friday** (`722,263` held-out flows) with zero random split.
- **Data Cleaning:** Dropped identifier columns (`Destination Port`, `Flow ID`, IPs, timestamps), removed `inf`/`NaN` and duplicate rows, removed any test rows overlapping with training feature vectors, and verified all 18 features have `|Pearson r| <= 0.54` with the label.

| Model / Class | Precision | Recall | F1 Score | Support / Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Random Forest — BENIGN** | `0.9196` | `0.9969` | `0.9567` | `589,198` flows (`FPR = 0.31%`) |
| **Random Forest — ATTACK** | `0.9783` | `0.6141` | `0.7546` | `133,065` unseen Thu–Fri attack flows |
| **Random Forest — Macro Average** | `0.9490` | `0.8055` | **`0.8556`** | Accuracy: `92.64%` (`DDoS` recall: `63.56%`) |
| **Isolation Forest (Unsupervised)** | `0.3938` | `0.1782` | `0.2453` | Fit on Mon–Wed benign only (`FPR = 6.19%`) |

### 2. Packet Engine Throughput & Mitigation
| Metric | Measured Result | Methodology & Bottleneck |
| :--- | :--- | :--- |
| **Packet Engine Throughput** | **19,531 pkt/s** (`0.051 ms/pkt`) | Measured on Apple Silicon (`arm64`) via **in-memory replay** of 5,000 54-byte Ethernet+IPv4+TCP SYN frames through `parse_packet` + `FlowTracker.update` + `RuleDetector.evaluate` in single-threaded Python 3.14. **Bottleneck:** Python's GIL and per-packet object allocation limit user-space throughput to ~20k pkt/s; high-rate DDoS mitigation belongs in kernel space (`eBPF/XDP`). |
| **eBPF/XDP vs `iptables` Drop** | *Unmeasured on macOS* (`xdp_drop.c` provided) | Requires Linux kernel `>= 5.10` with NIC XDP support; run `make benchmark` inside Linux Docker. |

### 3. Live Docker End-to-End Detection & Mitigation Latency
Measured live across the 5-container Docker Compose stack (`iptables` backend on Apple Silicon Colima VM):

| Attack Type | Detection Latency (Launch → Alert) | Time-to-Block (Launch → `iptables DROP`) |
| :--- | :--- | :--- |
| **SYN Flood** | `419.9 ms` | `422.6 ms` |
| **Port Scan** | `151.6 ms` | `153.1 ms` |
| **ICMP Flood** | `598.7 ms` | `609.8 ms` |
| **UDP Flood** | `839.7 ms` | `843.7 ms` |
| **ARP Spoofing** | `82.3 ms` | `84.1 ms` |
| **DNS Amplification** | `110.5 ms` | `111.7 ms` |

*2-second TTL auto-unblock verified live against `iptables` (`NETSENTINEL` chain).*

---

## Running Tests

```bash
make test
```
Runs all 18 unit and integration tests:
- `test_parsers.py`: Verifies Ethernet, 802.1Q VLAN, ARP, IPv4, TCP, UDP, ICMP, and DNS (with RFC 1035 compression) against Scapy.
- `test_flow.py`: Verifies 5-tuple flow tracking, TCP state machine (`SYN_SENT` -> `SYN_RECEIVED` -> `ESTABLISHED` -> `FIN_WAIT` -> `CLOSED`, `RESET`), and half-open tracking.
- `test_detection_rules.py`: Verifies all 6 rule detectors.
- `test_ml.py`: Trains & evaluates Random Forest + Isolation Forest on held-out split.
- `test_mitigation.py`: Verifies IP validation, OS backend detection, protected IPs, and TTL auto-unblock.
- `test_integration.py`: Launches all 6 simulated attacks through the FastAPI service and verifies alerts, auto-blocking, and `/ws/live` WebSocket streaming.

---

## Known Limitations
- **Docker Desktop on macOS** runs containers inside a Linux VM; `eBPF/XDP` driver-mode attachment requires a native Linux kernel (`>= 5.10`) with NIC XDP support, while Docker Desktop uses `iptables` inside the VM.
- **Native macOS `pfctl` and `libpcap` capture** require `sudo` privileges (`make native-capture`).
- **ML Dataset:** The bundled trainer generates a CIC-IDS2017-aligned 14-feature synthetic dataset by default so `make train` works offline without downloading multi-gigabyte PCAPs.
# NetSentinel
