# Ransomware Activity Detector

A Python desktop tool that monitors a selected directory for ransomware-like file-system behavior. It combines filename and extension indicators with burst detection, process inspection, and persistent event logging. The application is designed for defensive learning and controlled demonstrations; it is not a replacement for endpoint protection or incident-response tooling.

> **Safety notice:** Use the detector on folders you own or are authorized to monitor. Use the built-in simulation only in a disposable test directory. Never create, rename, encrypt, or modify files on a production system to test an alert. This project detects suspicious behavior; it does not remove malware or guarantee that a system is safe.

## Capabilities

The detector provides the following capabilities:

- Real-time monitoring through `watchdog`.
- Suspicious extension and filename-marker checks for patterns associated with ransomware families.
- Burst detection for unusually rapid file activity.
- Detection of rapid rename bursts.
- Optional process inspection through `psutil`.
- A Tkinter graphical interface for selecting a folder, starting monitoring, opening logs, and clearing stored events.
- CSV and SQLite persistence under the project `logs/` directory.
- A built-in safe simulation and test mode for demonstrating the detection logic.

## Architecture

The application is organized around three cooperating areas. The monitoring engine receives file-system events from `watchdog`. The detection layer evaluates indicators and burst thresholds. The persistence layer records events in both `logs/events.csv` and `logs/events.sqlite3`, while the Tkinter interface displays alerts and controls monitoring.

The current detector configuration includes a six-second burst window, a threshold of 20 events, and a rename-burst threshold of 10 events. These are educational defaults and should be reviewed before use in another environment.

## Requirements

| Requirement | Purpose |
| --- | --- |
| Python 3.9 or newer | Runs the detector and tests |
| Tkinter | Provides the desktop interface |
| `watchdog` | Receives file-system events |
| `psutil` | Supports process inspection |
| Windows or Linux | Supported operating-system environments |

On Ubuntu or Debian, install Tkinter if it is not already available:

```bash
sudo apt update
sudo apt install python3-tk
```

On Windows, install Python from [python.org](https://www.python.org/) and ensure that Tcl/Tk is included in the installer.

## Installation

Clone the repository and enter its directory:

```bash
git clone https://github.com/YAMI05-05/ransomware-detector-python.git
cd ransomware-detector-python
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the runtime dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install watchdog psutil
```

The project currently uses the Python standard library for CSV, SQLite, argument parsing, threading, and the graphical interface. No separate database server is required.

## Run the desktop application

Start the application with:

```bash
python ransomware_detector.py
```

Select a test directory in the interface and start monitoring. The application creates a `logs/` directory beside the script and stores events in:

```text
logs/events.csv
logs/events.sqlite3
```

Use the interface controls to stop monitoring, open the log directory, or clear the stored CSV and SQLite events. Clearing logs is destructive, so export or copy evidence first if you need to retain it.

## Run the built-in tests

The script exposes a test mode through `argparse`:

```bash
python ransomware_detector.py --test
```

The repository also includes focused test files. Run them individually with:

```bash
python test_01_indicator_ext.py
python test_02_indicator_marker.py
python test_03_burst_event.py
python test_04_burst_rename.py
python test_05_store_persistence.py
```

If you prefer the standard test discovery mechanism, run:

```bash
python -m unittest discover -p 'test_*.py'
```

## Safe demonstration workflow

Create a disposable directory that contains no personal or production data. Start the detector and select that directory. Use only the repository's built-in simulation or harmless file operations inside this test directory. Confirm that alerts appear and that the CSV and SQLite records are written. After testing, stop monitoring and remove the disposable directory.

Do not use real ransomware, real encryption malware, or a production share for demonstrations. A detection test should never put user data at risk.

## Event records

Each stored event contains a timestamp, severity level, event type, affected path, and explanatory details. The CSV file is convenient for quick inspection and spreadsheet analysis. The SQLite database is useful for structured queries and future reporting.

Example read-only SQLite query:

```bash
sqlite3 logs/events.sqlite3 'SELECT ts, level, type, path, details FROM events ORDER BY id DESC LIMIT 20;'
```

If the `sqlite3` command-line client is not installed, inspect the database with Python's built-in `sqlite3` module or a trusted database viewer.

## Limitations

The tool relies on user-space file-system events and heuristic indicators. It can generate false positives, miss stealthy or novel behavior, and cannot provide kernel-level visibility. It does not decrypt files, terminate malicious processes, quarantine files, or replace professional endpoint detection and response. Its indicator lists and thresholds are educational and should not be treated as complete threat intelligence.

## Learning outcomes

This project demonstrates event-driven programming, behavioral detection, burst analysis, GUI development, cross-platform file monitoring, process inspection, and dual-format evidence storage. It is particularly useful for learning how defensive tools translate low-level file activity into explainable alerts.

## Repository

[View the project on GitHub](https://github.com/YAMI05-05/ransomware-detector-python)
