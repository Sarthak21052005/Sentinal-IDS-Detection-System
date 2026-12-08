# SENTINAL — Intrusion Detection and Defense System

**Phase 1: Network Intrusion Detection System (IDS) MVP**

SENTINAL is a B.Tech Computer Science and Engineering (Cyber Security) major project. It monitors traffic in an isolated network lab, identifies suspicious activity, generates security events, classifies threats, and is intended to demonstrate controlled intrusion prevention.

> **Current phase:** Phase 1 — Core IDS implementation  
> **Development:** Windows 11 with VS Code  
> **Runtime:** Ubuntu Server VM  
> **Traffic generation:** Kali Linux VM  
> **Protected endpoint:** Ubuntu Desktop VM  
> **Status:** Active development

---

## 1. Phase 1 Scope and Status

AI/ML-based detection is intentionally excluded from Phase 1.

| Feature | Status | Notes |
|---|---|---|
| Live packet capture | Implemented | Scapy `AsyncSniffer` captures on both monitored Ubuntu Server interfaces |
| Packet processing | Implemented | Normalizes packet and protocol metadata |
| ARP spoofing detection | Implemented; lab validation ongoing | Learns observed IP-to-MAC mappings and reports conflicting mappings with cooldown |
| DNS anomaly detection | Pending | DNS metadata extraction is available in the packet processor |
| Rule-based signature detection | Pending | Detection rules remain to be implemented |
| Threat scoring and severity | Foundation implemented | Initial scoring and severity classification exist; integration and calibration remain |
| FastAPI backend | Implemented | REST APIs, traffic endpoints, health endpoint and WebSocket broadcast |
| SQLite event logging | Implemented | Security events are stored using SQLAlchemy |
| React security dashboard | Implemented incrementally | Dashboard, event views, incident details and Network Monitor |
| Basic IPS demonstration | Pending | Must be controlled, reversible and restricted to the isolated lab |

A feature should only be marked complete after its implementation and testing are verified. A working foundation does not mean the complete feature has passed end-to-end validation.

## 2. Technology Stack

| Area | Technology |
|---|---|
| Development OS | Windows 11 |
| Runtime OS | Ubuntu Server |
| Attacker / traffic generator | Kali Linux |
| Protected endpoint | Ubuntu Desktop |
| Virtualization | Oracle VirtualBox |
| Backend language | Python |
| Packet capture and parsing | Scapy |
| Backend framework | FastAPI |
| ASGI server | Uvicorn |
| ORM | SQLAlchemy |
| Database | SQLite |
| Frontend | React with Vite |
| Routing | React Router |
| Styling | Tailwind CSS 4 and project CSS |
| Icons | Lucide React |
| Live traffic transport | WebSockets |
| Version control | Git and GitHub |

## 3. Lab Architecture

The lab uses three VirtualBox VMs. Ubuntu Server acts as the gateway and monitoring sensor between two isolated internal networks.

```text
                  Windows 11 Host
           Code editing, VS Code and Git only
                          |
                        GitHub
                          |
                  Ubuntu Server VM
                  SENTINAL gateway
                  /              \
                 /                \
        ATTACKER-LAN             TARGET-LAN
        10.10.10.0/24             10.10.20.0/24
              |                        |
         Kali Linux              Ubuntu Desktop
         Attacker                Protected target
         10.10.10.10             10.10.20.20
              |                        |
              +---- 10.10.10.30  10.10.20.30 ----+
                        Ubuntu Server
                        Scapy sensor
                        FastAPI backend
                        SQLite database
                        React frontend
```

### VM network configuration

| VM | Interface | Network | Address |
|---|---|---|---|
| Kali Linux | `eth0` | ATTACKER-LAN | `10.10.10.10/24` |
| Ubuntu Server | `enp0s8` | ATTACKER-LAN | `10.10.10.30/24` |
| Ubuntu Server | `enp0s9` | TARGET-LAN | `10.10.20.30/24` |
| Ubuntu Desktop | `enp0s8` | TARGET-LAN | `10.10.20.20/24` |

The VMs also have NAT adapters for Internet access. Ubuntu Server has IPv4 forwarding enabled.

Persistent routes:
- Kali: `10.10.20.0/24` via `10.10.10.30` on `eth0`.
- Ubuntu Desktop: `10.10.10.0/24` via `10.10.20.30` on `enp0s8`.

The routes and connectivity have been configured for persistence across VM restarts.

### Security boundary

All attack simulations and IPS experiments must remain inside the isolated ATTACKER-LAN and TARGET-LAN lab. Do not perform spoofing, scanning or blocking demonstrations on public, college, home or production networks.

## 4. Repository Layout

```text
Sentinal-IDS-Detection-System/
├── backend/
│   ├── __init__.py
│   ├── main.py
│   ├── api/
│   │   └── schemas.py
│   └── database/
│       ├── database.py
│       ├── models.py
│       ├── migrate.py
│       └── sentinal.db             # Runtime-generated; do not commit
│
├── detection-engine/
│   ├── __init__.py
│   ├── packet_capture.py
│   ├── packet_processor.py
│   ├── event_logger.py
│   └── detection_engine.py
│
├── frontend/
│   ├── src/
│   │   ├── assets/
│   │   ├── components/
│   │   │   ├── layout/
│   │   │   └── network-monitor/
│   │   ├── hooks/
│   │   ├── pages/
│   │   ├── services/
│   │   └── styles/
│   ├── package.json
│   └── vite.config.js
│
├── ips/                            # Planned IPS implementation
├── tests/
├── documentation/
├── .gitignore
└── README.md
```

The `detection-engine` directory intentionally retains its hyphenated name. Its modules are loaded using the project's current import setup; do not rename it without updating imports.

## 5. Backend

The FastAPI application is in `backend/main.py`. It initializes the database, starts packet capture for the monitored interfaces during application lifespan, and exposes health, event and traffic endpoints.

### Current API surface

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Root endpoint |
| GET | `/api/health` | Backend and capture health |
| POST | `/api/events` | Create a security event |
| GET | `/api/events` | Retrieve security events |
| GET | `/api/events/{event_id}` | Retrieve one event |
| GET | `/api/traffic` | Retrieve buffered packet metadata |
| GET | `/api/traffic/stats` | Retrieve capture and buffer statistics |
| WebSocket | `/ws/traffic` | Receive live packet metadata |

Interactive API documentation is available at `/docs` while the backend is running.

### Health check

Run on Ubuntu Server:

```bash
curl http://127.0.0.1:8000/api/health
```

The response reports backend health, monitored-interface capture state and active WebSocket connections.

### Live traffic behavior

- Scapy captures traffic on `enp0s8` and `enp0s9`.
- The packet processor converts packets into normalized metadata.
- The backend keeps a bounded in-memory traffic buffer with a capacity of 2,000 records.
- `GET /api/traffic` returns recent buffered records.
- `GET /api/traffic/stats` returns cumulative capture and buffer statistics.
- `/ws/traffic` broadcasts new normalized packet records to connected frontend clients.
- Each WebSocket client has a bounded outgoing queue; when it fills, the oldest queued update is dropped.

The WebSocket sends decoded metadata, not full raw packet bytes or PCAP files. The Network Monitor is a live metadata monitor, not a complete Wireshark replacement.

## 6. Packet Processing and Detection

### Packet processor

File: `detection-engine/packet_processor.py`

The processor supports ARP, IPv4 and IPv6 metadata and extracts available fields such as:

- Capture timestamp and interface
- Source and destination IP addresses
- Source and destination MAC addresses
- Protocol and IP version
- Source and destination ports
- Packet size and TTL / hop limit
- TCP flags
- ICMP type and code
- ARP operation and ARP address fields
- DNS transaction, query and response metadata

The processor returns normalized Python data for the detection engine, event logger and live traffic monitor.

### ARP spoofing detection

File: `detection-engine/detection_engine.py`

The current ARP detector:
1. Processes ARP replies.
2. Learns the first observed IP-to-MAC mapping, scoped to the capture interface.
3. Compares later observations for the same interface and IP.
4. Creates an `ARP_SPOOFING_SUSPECTED` event when a different MAC is observed.
5. Records the previous and observed MAC addresses.
6. Applies a cooldown to avoid repeatedly reporting the same conflict.
7. Retains the original learned mapping when a conflict is detected.

This is a first-observed in-memory baseline, not a cryptographically trusted or persistent inventory. A mapping conflict is evidence to investigate, not by itself definitive proof of malicious activity.

### Threat scoring

The current scoring foundation assigns initial scores to event categories and maps scores to severity levels. It needs further calibration, integration and testing as DNS and signature rules are added.

## 7. Database and Event Logging

SENTINAL uses SQLite through SQLAlchemy.

Database path on Ubuntu:

```text
backend/sentinal.db
```

The database is initialized by the backend. The current event model includes:

- Event ID and timestamp
- Event type
- Source and destination IP addresses
- Source and destination MAC addresses
- Protocol and ports
- Packet size and interface
- ARP operation and previous / observed MAC addresses
- Packet details
- Threat score and severity
- Detection method and description
- Response action and response status

The event logger connects detection results to SQLite. The database is runtime data and must not be committed to the repository.

## 8. Frontend

The frontend is a React application built with Vite. Its source is organized into separate component, hook, page, service and style directories.

Current implemented views include:
- Dashboard
- Security Events
- Incident Details
- Network Monitor
- Threat Detection and Settings page foundations

### Network Monitor

The Network Monitor combines REST history/statistics with WebSocket updates.

Current capabilities:
- Live packet metadata table
- Capture and buffer statistics
- WebSocket connection status
- Protocol, IP and interface filters
- Packet selection and details panel
- Pause and resume of frontend display updates
- Clear of the frontend's displayed packet list
- Refresh of buffered packet history

**Clear button:** Clears the frontend display only. It does not stop Scapy, clear the backend's in-memory buffer, reset the cumulative capture counter, or delete SQLite security events.

**Pause button:** Pauses updates to the frontend display. Backend packet capture and detection continue.

### Start the frontend development server

Run on Ubuntu Server in a separate terminal:

```bash
cd ~/Sentinal/Sentinal-IDS-Detection-System/frontend
npm install
npm run dev -- --host 0.0.0.0
```

Open from Ubuntu Desktop:

```text
http://10.10.20.30:5173
```

From Kali:

```text
http://10.10.10.30:5173
```

The Vite development proxy forwards `/api` and `/ws` requests to the backend on the same Ubuntu Server. This development server is intended for lab development and demonstrations, not production deployment.

## 9. Ubuntu Server Runtime Service

The backend is managed by systemd and configured to start at boot.

Service name:

```text
sentinal-backend.service
```

Check status:

```bash
sudo systemctl status sentinal-backend --no-pager
```

Start, stop or restart:

```bash
sudo systemctl start sentinal-backend
sudo systemctl stop sentinal-backend
sudo systemctl restart sentinal-backend
```

View recent logs:

```bash
sudo journalctl -u sentinal-backend -n 50 --no-pager
```

Follow logs:

```bash
sudo journalctl -u sentinal-backend -f
```

The service runs as the normal `server` user with `CAP_NET_RAW` for packet capture. Do not run the complete FastAPI backend as root. The service uses one Uvicorn worker because packet capture is initialized in the application lifespan.

## 10. Environment Setup

### Ubuntu Server prerequisites

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
```

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r backend/requirements.txt
```

Install frontend dependencies:

```bash
cd frontend
npm install
```

Use the committed `backend/requirements.txt` as the source of truth for the current Python dependency list.

## 11. Development and Git Workflow

### Machine responsibilities

**Windows 11 host**
- Edit source code in VS Code.
- Run Git commands.
- Commit and push code to GitHub.
- Do not use Windows for runtime testing of the IDS.

**Ubuntu Server**
- Pull source changes.
- Run FastAPI and packet capture.
- Run the frontend development server for lab testing.
- Store runtime SQLite data.

**Kali Linux**
- Generate controlled test traffic inside the isolated lab.

**Ubuntu Desktop**
- Act as the protected endpoint and provide a second vantage point for accessing the frontend.

### Repository

https://github.com/Sarthak21052005/Sentinal-IDS-Detection-System

### Branching strategy

- `main`: integration/stable branch.
- `feature/backend-foundation`: feature branch used for backend foundation and Network Monitor work.

The backend foundation and Network Monitor work was merged into `main` through Pull Request #2. Keep future work in feature branches and merge reviewed, tested changes into `main` through pull requests.

### Windows workflow

```powershell
cd E:\Projects\Sentinal-IDS-Detection-System
git status
git switch feature/backend-foundation
git add <intended-files>
git commit -m "Describe the change"
git push origin feature/backend-foundation
```

Create or update a pull request to merge feature work into `main`.

### Ubuntu update workflow

```bash
cd ~/Sentinal/Sentinal-IDS-Detection-System
git switch main
git pull --ff-only origin main
```

Check `git status` and stage only intended source files. Never commit `.venv`, `node_modules`, SQLite databases, secrets or generated packet captures.

## 12. Testing Strategy

All active packet tests must run inside the isolated VirtualBox lab.

Suggested checks:
1. Confirm the backend service is healthy on Ubuntu Server.
2. Confirm both monitored interfaces are reported active.
3. Open the frontend from Ubuntu Desktop or Kali.
4. Confirm the Network Monitor WebSocket connects.
5. Generate ordinary traffic from Kali to Ubuntu Desktop.
6. Verify packet metadata appears in the Network Monitor.
7. Verify filters and packet details.
8. Verify ARP conflict detection with an authorized, controlled lab test.
9. Verify generated security events are stored and retrievable.
10. Test detection rules, false positives and IPS behavior separately before declaring them complete.

Ordinary traffic-generation example from Kali:

```bash
ping -c 5 10.10.20.20
```

Do not use spoofing or blocking commands outside the isolated lab. Document the test setup, expected result and observed result for each detection test.

## 13. Remaining Phase 1 Work

- Implement DNS anomaly detection and validate it with controlled lab traffic.
- Implement rule-based signature detection.
- Integrate and calibrate threat scoring across detection categories.
- Expand automated tests for packet processing and detection rules.
- Validate ARP detection against controlled test cases and document limitations.
- Implement the controlled, reversible IPS demonstration.
- Add response-action logging and verification.
- Complete end-to-end testing and project documentation.
- Evaluate performance, detection accuracy and false positives.

## 14. Development and Safety Principles

1. Keep all attack simulations inside the isolated lab.
2. Keep packet capture, packet processing, detection, scoring, event logging and response responsibilities separated.
3. Use a consistent event schema across modules.
4. Treat observed anomalies as signals requiring investigation, not automatic proof of an attack.
5. Keep IPS actions disabled until they are explicitly implemented, tested and reversible.
6. Do not run the full backend as root.
7. Do not commit runtime databases, virtual environments, dependency folders, secrets or packet captures.
8. Keep `main` stable and use pull requests for integration.
9. Update feature status only when implementation and testing evidence supports it.
10. Preserve working code and test changes in the Ubuntu/Kali lab environment.

---

**Project:** SENTINAL — Intrusion Detection and Defense System  
**Program:** B.Tech Computer Science and Engineering (Cyber Security)  
**Phase:** Phase 1 — Core IDS implementation  
**Repository:** [SENTINAL on GitHub](https://github.com/Sarthak21052005/Sentinal-IDS-Detection-System)
