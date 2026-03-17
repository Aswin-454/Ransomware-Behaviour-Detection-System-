# 🔐 Ransomware Behaviour Detection System

> A real-time, behaviour-based ransomware detection and response system for Linux — built entirely in Python.

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)
![Platform](https://img.shields.io/badge/Platform-Linux-orange?style=flat-square&logo=linux)
![GUI](https://img.shields.io/badge/GUI-PyQt6-green?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-purple?style=flat-square)
![Phase](https://img.shields.io/badge/Phase-2%20Complete-teal?style=flat-square)

---

## 📖 Overview

Traditional antivirus tools rely on **signature-based detection** — they can only catch ransomware they have already seen. This project takes a different approach: it detects ransomware by analysing **how it behaves**, not what it looks like.

The system monitors file system activity, process behaviour, entropy levels, and decoy file integrity in real time. When suspicious behaviour is detected, it calculates a **threat score**, escalates through severity levels, and can automatically contain the threat.

---

## ✨ Features

- **Behaviour-based detection** — no signatures, no virus definitions
- **Shannon entropy analysis** — detects encrypted files by measuring randomness
- **Honeyfile traps** — decoy files that trigger instant alerts when touched
- **Live threat scoring** — weighted scoring system (Normal → Suspicious → Ransomware)
- **Score decay** — threat score automatically reduces during quiet periods
- **Process monitoring** — detects high CPU usage and suspicious execution paths
- **Automated response** — SIGSTOP → SIGKILL containment sequence
- **PyQt6 dashboard** — real-time GUI with live graphs, log feed, and alert popups
- **Simulation mode** — built-in ransomware attack simulator for testing
- **Portable executable** — PyInstaller build, no Python required on target

---

## 🖥️ Dashboard Preview

The GUI dashboard includes:

| Panel | Description |
|---|---|
| Threat Score | Live score (0–100) with colour-coded level indicator |
| Threat Level | NORMAL / SUSPICIOUS / RANSOMWARE badge |
| CPU Graph | Live system CPU usage with 80% threshold line |
| File Event Graph | File modification rate with 10 events/s threshold line |
| Honeyfile Status | Real-time status of all 5 decoy files |
| Detected Files | Table of flagged files with timestamp and signal type |
| Live Log Feed | Colour-coded log stream (INFO / WARNING / CRITICAL) |
| Suspicious Popup | User prompt when activity crosses SUSPICIOUS threshold |

---

## 🏗️ Architecture

```
ransomware_detection/
├── gui.py                  # PyQt6 dashboard — main entry point
├── main.py                 # CLI entry point (no GUI)
├── detection_engine.py     # Threat scoring, decay, alert logic
├── file_monitor.py         # Watchdog-based file system monitor
├── entropy_checker.py      # Shannon entropy analysis per file
├── honeyfile_monitor.py    # Decoy file deployment and integrity check
├── process_monitor.py      # CPU and suspicious path detection
├── response_engine.py      # SIGSTOP / SIGKILL containment
├── logger_setup.py         # Rotating log file + console output
├── simulate_attack.py      # Safe ransomware behaviour simulator
└── test_folder/            # Monitored directory (auto-created)
```

---

## 🔍 Detection Pipeline

```
simulate_attack.py  ──────────────────────────────────────────┐
                                                               │
file_monitor.py ──── on_created / on_modified / on_moved ─────┤
                                                               │
entropy_checker.py ── Shannon entropy per file ───────────────┤
                                                               ▼
honeyfile_monitor.py ── watchdog + integrity polling ──► detection_engine.py
                                                               │
process_monitor.py ── CPU + suspicious paths ─────────────────┤
                                                               │
                                              ┌────────────────┴─────────────┐
                                              │   Threat Score (0–100)       │
                                              │   NORMAL     ≤ 30            │
                                              │   SUSPICIOUS ≤ 70            │
                                              │   RANSOMWARE > 70            │
                                              └────────────────┬─────────────┘
                                                               │
                                        ┌──────────────────────┼──────────────┐
                                        ▼                       ▼              ▼
                                 logger_setup.py         response_engine.py  gui.py
                                 alerts.log              SIGSTOP → SIGKILL   Dashboard
```

---

## 📊 Threat Scoring Table

| Behaviour | Score |
|---|---|
| Rapid file modifications (>10 in 10s) | +20 |
| Suspicious extension change (.enc, .locked, etc.) | +30 |
| High CPU usage (>80%) | +10 |
| Entropy spike (>7.5) | +40 |
| Honeyfile accessed / modified / deleted | +100 |

> Score is capped at **100**. It decays by 10 points every 15 seconds during quiet periods. Active RANSOMWARE alerts do not decay — they require explicit reset after containment.

---

## 🚀 Installation

### Prerequisites

```bash
# Python 3.10+
python3 --version

# Install dependencies
pip install PyQt6 pyqtgraph watchdog psutil
```

### Clone and run

```bash
git clone https://github.com/YOUR_USERNAME/ransomware-detection.git
cd ransomware-detection

mkdir -p test_folder
python gui.py
```

---

## 🧪 Running the Simulation

The built-in simulator safely replicates ransomware behaviour without any real malware:

**From the GUI** — click the **▶ Run Simulation** button in the dashboard header.

**From the terminal:**

```bash
python simulate_attack.py
```

The simulator will:
1. Create 50 plaintext files with randomised extensions
2. Overwrite each file with high-entropy (pseudo-encrypted) bytes
3. Rename each file to `.enc`
4. Drop a fake ransom note

This triggers velocity detection, entropy spikes, and extension change signals — enough to cross the RANSOMWARE threshold within seconds.

---

## 📦 Building a Portable Executable

```bash
pip install pyinstaller

pyinstaller \
    --onefile \
    --windowed \
    --name "RansomwareDetection" \
    --add-data "test_folder:test_folder" \
    --add-data "simulate_attack.py:." \
    gui.py

# Executable is at: dist/RansomwareDetection
```

The resulting binary is fully self-contained (~77 MB) and runs on any Linux x86_64 system without Python installed.

---

## 🛡️ Honeyfile Traps

Five decoy files are automatically deployed in the monitored directory on startup:

```
AAA_Important_Financials.docx
AAA_Passwords_Backup.txt
AAA_Employee_Records.xlsx
AAA_Crypto_Wallet_Keys.txt
AAA_System_Credentials.pdf
```

The `AAA_` prefix sorts them to the top of directory listings, maximising the chance ransomware encounters them first. Any modification, rename, or deletion of these files immediately adds **+100** to the threat score — enough to trigger a RANSOMWARE alert on its own.

---

## 📁 Log Files

All alerts are written to `alerts.log` in the project directory using a rotating file handler (5 MB × 3 files). The console shows INFO and above; the log file captures everything including per-signal DEBUG entries.

Example log entries:

```
2026-03-17 09:45:46 - INFO    - Ransomware Detection System — Phase 2
2026-03-17 09:45:52 - WARNING - ⚠  SUSPICIOUS ACTIVITY | Score: 40 | Signals: 1
2026-03-17 09:45:52 - CRITICAL - 🚨 RANSOMWARE DETECTED | Score: 100 | PIDs: unknown | Signals: 3
2026-03-17 09:45:52 - CRITICAL -   [+40] Entropy spike [7.5628]: test_folder/file0.docx (pid=?)
2026-03-17 09:45:52 - CRITICAL -   [+30] Suspicious extension change: test_folder/file0.docx.enc (pid=?)
```

---

## 🗺️ Project Phases

| Phase | Description | Status |
|---|---|---|
| Phase 1 | Basic monitoring framework (file + process + logging) | ✅ Complete |
| Phase 2 | Advanced detection (entropy, honeyfiles, scoring, response, GUI) | ✅ Complete |
| Phase 3 | PID correlation — tie file events to specific processes | 🔲 Planned |
| Phase 4 | Automatic response system with GUI confirmation | 🔲 Planned |
| Phase 5 | Enhanced GUI dashboard with forensic timeline | 🔲 Planned |

---

## ⚠️ Known Limitations

- **PID unknown** — file events are detected but cannot yet be tied to a specific process PID (Phase 3)
- **Linux only** — uses inotify via watchdog; not compatible with Windows or macOS
- **No signature detection** — purely behaviour-based; very slow ransomware that stays under thresholds may evade detection
- **Requires root for SIGKILL** — the response engine needs `CAP_KILL` or root to terminate processes owned by other users

---

## 🔧 Configuration

Key settings are at the top of each module:

| File | Variable | Default | Description |
|---|---|---|---|
| `detection_engine.py` | `SCORE_MAX` | `100` | Hard cap on threat score |
| `detection_engine.py` | `SCORE_DECAY_INTERVAL` | `15.0s` | Seconds between decay ticks |
| `detection_engine.py` | `LEVEL_SUSPICIOUS` | `70` | Score threshold for suspicious |
| `file_monitor.py` | `VELOCITY_ALERT_COOLDOWN` | `5s` | Min seconds between velocity alerts |
| `process_monitor.py` | `CPU_THRESHOLD` | `80%` | CPU % to flag a process |
| `entropy_checker.py` | `ENTROPY_ENCRYPTED_THRESHOLD` | `7.99` | Entropy score for encrypted files |
| `simulate_attack.py` | `NUM_FILES` | `50` | Number of files to encrypt |
| `simulate_attack.py` | `DELAY_SECONDS` | `0.05` | Delay between each file |

---

## 📚 Dependencies

| Library | Purpose |
|---|---|
| `PyQt6` | GUI framework |
| `pyqtgraph` | Real-time graphs |
| `watchdog` | File system event monitoring (inotify) |
| `psutil` | Process and CPU monitoring |

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👤 Author

Built as a Phase 2 behaviour-based ransomware detection research project on Linux (Kali).

---

> **Disclaimer:** This project is intended for educational and research purposes only. The simulation scripts are safe and self-contained. Never run this system against production environments without authorisation.
