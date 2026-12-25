# File Integrity Monitoring System (FIM Shield)

A professional Windows 11 desktop cybersecurity application built with Python that monitors files and directories, detects unauthorized modifications, tracks newly created, moved, or deleted files, and generates security alerts and reports using **SHA-256** cryptographic hashing.

---

## Project Overview

**FIM Shield** establishes a trusted cryptographic baseline (`baseline.json`) for a selected directory and continuously or on-demand verifies every file's integrity against that baseline. It pairs a modern dark-navy **CustomTkinter** dashboard with real-time file-system event monitoring powered by **`watchdog`**, structured alert history management, rotating activity logs, and exportable **JSON** and **CSV** audit reports.

## Problem Statement

Unauthorized tampering, malware drops, accidental deletions, and silent configuration changes can compromise systems long before they are discovered. Without cryptographic integrity checks and real-time visibility, organizations lack a reliable way to prove whether sensitive files remain unchanged from a known-good state.

FIM Shield addresses this problem by:
- Computing read-only **SHA-256** hashes for every monitored file.
- Detecting modifications, creations, deletions, and renames/moves accurately.
- Preventing unapproved baseline overwrites through explicit user confirmation.
- Producing auditable alerts, logs, and structured reports for incident review.

---

## Features

- **SHA-256 Cryptographic Hashing**
  - Streaming read-only binary hashing (`64 KiB` chunks) suitable for large files.
  - Constant-time hash comparison via `hmac.compare_digest`.
- **Integrity Verification Engine**
  - Detects **Modified**, **New (Created)**, **Deleted**, and **Unchanged** files.
  - Handles unreadable or permission-denied files without falsely flagging them as deleted.
- **Protected Baseline Management**
  - Stores relative POSIX paths and SHA-256 hashes in `baseline.json` using atomic writes.
  - Strictly validates schema, algorithm, hash format, and rejects path traversal (`..` / absolute paths).
  - Requires explicit user confirmation before overwriting an existing baseline or authorizing updates.
- **Real-Time Monitoring (`watchdog`)**
  - Tracks file creation, modification, deletion, and movement/renaming continuously.
  - Suppresses duplicate Windows `create+modify` bursts and spurious timestamp-only writes by comparing content hashes and applying a cooldown deduplication window.
  - Runs safely on a background thread and updates the GUI through thread-safe queues.
- **Security Alerts & History**
  - Displays alerts with timestamp, event type, severity (`HIGH`, `MEDIUM`, `LOW`, `INFO`), filename, source (`SCAN` / `REALTIME` / `SYSTEM`), and hash details.
  - Filterable alert history persisted to `logs/alert_history.json`.
- **Report Generation**
  - Exports timestamped **JSON** and **CSV** scan reports to `reports/` containing scan date, status, total files, modified/new/deleted/unchanged counts, and per-file hash details.
- **Modern Dark-Navy Cybersecurity Dashboard**
  - Navigation sidebar (`Dashboard`, `Alerts`, `Baseline`, `Reports`, `Logs`).
  - Security status indicator (`SECURE`, `ALERT DETECTED`, `WARNING`, `NO BASELINE`).
  - KPI summary cards for Total Monitored, Modified, New, and Deleted files.
  - Live monitoring activity log viewer synchronized with `logs/fim.log`.
- **Security Safeguards**
  - Never modifies or deletes monitored user files.
  - Never follows symbolic links during scanning to avoid loops or directory escapes.
  - Automatically excludes the application's own `baseline.json`, `reports/`, and `logs/` unless explicitly selected by the user.

---

## Technology Stack

| Component | Technology |
| --- | --- |
| Language | Python 3 (tested on Python 3.14 on Windows 11) |
| GUI Framework | CustomTkinter + Tkinter (`ttk.Treeview`) |
| Cryptographic Hashing | `hashlib` (SHA-256) + `hmac` |
| File Operations | `os`, `pathlib` |
| Real-Time Monitoring | `watchdog` |
| Data & Reporting | `json`, `csv` |
| Logging | `logging` (`RotatingFileHandler`) |

---

## Project Architecture

```text
File-Integrity-Monitor/
│
├── main.py                # Application entry point, CustomTkinter GUI dashboard & watchdog monitor
├── file_scanner.py        # Safe recursive scanner, exclusion rules & metadata extraction
├── hash_generator.py      # Read-only streaming SHA-256 hashing & safe hash comparison
├── integrity_checker.py   # Compares live scans against validated baselines
├── baseline_manager.py    # Baseline creation, validation, atomic saves & authorized updates
├── alert_manager.py       # Thread-safe alerts, deduplication & history persistence
├── report_generator.py    # JSON and CSV report generation
├── baseline.json          # Stored baseline (relative paths + SHA-256 hashes)
├── requirements.txt       # Python dependencies
├── README.md              # Project documentation
│
├── monitored_files/       # Default monitored directory (includes sample files)
├── reports/               # Generated JSON and CSV scan reports
└── logs/                  # Rotating application logs (fim.log) & alert_history.json
```

---

## Installation Instructions (Windows 11)

1. **Ensure Python 3 is installed** (with Tkinter support included in the standard Windows installer):
   ```powershell
   python --version
   ```

2. **Navigate to the project directory:**
   ```powershell
   cd File-Integrity-Monitor
   ```

3. **(Recommended) Create and activate a virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

4. **Install dependencies:**
   ```powershell
   python -m pip install -r requirements.txt
   ```

---

## Execution Instructions

Start the desktop dashboard:

```powershell
python main.py
```

### Quick Start Workflow
1. Click **Select Folder** (or use the default `monitored_files/` directory).
2. Click **Create Baseline** to capture trusted SHA-256 hashes into `baseline.json`.
3. Click **Start Monitoring** to enable real-time `watchdog` event detection.
4. Click **Scan Now** at any time to perform a full cryptographic verification scan.
5. Modify, add, or delete a file in the monitored folder to see real-time alerts and updated KPI counters.
6. Click **Export Report** (or open the **Reports** view) to generate timestamped JSON and CSV reports in `reports/`.
7. After verifying legitimate changes, open the **Baseline** view and click **Authorize Baseline Update** (protected by explicit confirmation) to update `baseline.json`.

---

## Screenshots

### Dashboard Overview — Secure Baseline State
After establishing a trusted baseline and verifying the directory with no active changes, the dashboard reports **`SECURE`** (`7` monitored files, `0` modified, `0` new, `0` deleted), alongside alert history and matching `[SECURE]` activity logs.

![Dashboard Overview — Secure Baseline State](docs/image%20copy.png)

### Dashboard Overview — Alert Detected State
When an untracked file (`abc.txt`) is added to the monitored directory and scanned, the status badge switches to **`ALERT DETECTED`**, KPI counters update (`8` monitored, `1` new), a **`CREATED` (`MEDIUM`)** alert is recorded with its SHA-256 hash, and the event is written to `logs/fim.log`.

![Dashboard Overview — Alert Detected State](docs/image.png)

### Other Views
- **Security Alerts View** — Filterable alert history with severity and hash mismatch details.
- **Baseline Management View** — Stored SHA-256 hashes, validation, and authorized update controls.
- **Scan Reports View** — Exported JSON and CSV audit reports inside `reports/`.

---

## Future Enhancements

- **Email / Webhook Alerting** — Optional desktop toast, SMTP, or Slack/Teams notifications for `HIGH` severity alerts.
- **Baseline Integrity Signing** — HMAC or digital signature verification for `baseline.json` using a user-supplied secret or Windows DPAPI.
- **Scheduled Automated Scans** — Configurable periodic background scans in addition to real-time watching.
- **Custom Exclusion Patterns** — GUI editor for glob patterns (e.g., `*.tmp`, `*.log`, cache directories).
- **PDF Executive Reports** — Formatted PDF security audit summaries alongside JSON and CSV exports.
- **Standalone Windows Executable** — Packaging with PyInstaller for deployment without a Python runtime.
"# File-Integrity-Monitor" 
