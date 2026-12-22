# SENTINEL Antivirus

**A Python-based Windows Desktop Security Application**

SENTINEL is an educational cybersecurity project designed to provide basic file scanning, hash-based threat detection, real-time folder monitoring, and quarantine management through a desktop interface.

The project focuses on learning antivirus concepts, file security, threat detection, and Windows application development.

---

## Project Overview

SENTINEL uses SHA-256 hashing to identify files matching known signatures stored in a local JSON signature database.

It provides a graphical interface for scanning files, monitoring selected folders, reviewing detection history, and managing quarantined files.

## Features

### 1. File Scanning
- Quick Scan
- Custom Folder Scan
- Individual File Scanner
- SHA-256 hash calculation
- Local signature-based detection

### 2. Real-Time Monitoring
- Monitor selected folders.
- Detect file activity.
- Identify files matching known signatures.
- Start, stop, and restart monitoring.

### 3. Quarantine Management
- Quarantine detected files.
- Manage quarantined items.
- Store quarantine records.

### 4. Scan History
- Maintain scan history using SQLite.
- Store scan results.
- Review previous scanning activity.

### 5. Dashboard
- Desktop graphical interface.
- Scan statistics.
- Monitoring status.
- Security activity overview.

### 6. Settings
- Application configuration.
- Scan exclusions.
- Persistent settings storage.

### 7. Windows Application Packaging
- Windows x64 executable.
- PyInstaller-based packaging.
- Portable folder-based application distribution.
- Bundled application resources.
- Separate application data storage under `%LOCALAPPDATA%\SENTINEL`.

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application development |
| PySide6 | Desktop GUI |
| SQLite | Local data storage |
| SHA-256 | File hashing |
| JSON | Signature database |
| Watchdog | File system monitoring |
| PyInstaller | Windows executable packaging |
| Pytest | Automated testing |
| Git & GitHub | Version control |

---

## Project Structure

```text
SENTINEL-ANTIVIRUS/
│
├── data/
│   └── signatures.json
│
├── history/
│   ├── history_store.py
│   └── models.py
│
├── monitoring/
│   └── file_monitor.py
│
├── quarantine/
│   ├── models.py
│   ├── quarantine_manager.py
│   └── quarantine_store.py
│
├── scanner/
│   ├── detection.py
│   └── scan.py
│
├── settings/
│   ├── models.py
│   ├── settings_manager.py
│   └── settings_store.py
│
├── pyshield/
│   └── ui/
│       ├── main_window.py
│       ├── file_scan_worker.py
│       ├── monitor_worker.py
│       ├── quarantine_worker.py
│       ├── scan_worker.py
│       └── theme.py
│
├── tests/
│
├── app_paths.py
├── main.py
├── requirements.txt
├── SENTINEL.spec
├── PACKAGING.md
└── README.md
```

---

## Installation and Usage

### Option 1: Windows Executable

Download the latest Windows x64 package from the GitHub Releases section.

1. Download `SENTINEL-Windows-x64.zip`.
2. Extract the ZIP file.
3. Open the extracted folder.
4. Run `SENTINEL.exe`.

No separate Python installation should be required for the packaged application.

### Option 2: Run from Source

**Requirements:**
- Python 3.10 or compatible version used by the project.
- Windows operating system.
- Git.

Clone the repository:

```bash
git clone https://github.com/Manesh-Darde/SENTINEL-ANTIVIRUS.git
```

Navigate into the project:

```bash
cd SENTINEL-ANTIVIRUS
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run SENTINEL:

```bash
python main.py
```

---

## Testing

SENTINEL includes automated tests using Pytest.

Run the test suite:

```bash
pytest -v
```

**Latest reported automated test result:**
- 62 tests passed.
- 0 tests failed.

Refer to `BUILD-TEST-REPORT.md` for the recorded build and testing details.

---

## Detection Limitations

SENTINEL currently uses local SHA-256 signature matching.

This means:

- It detects files whose hashes match entries in its local signature database.
- It does not provide comprehensive malware detection.
- Unknown or unmatched files are not guaranteed to be safe.
- It does not replace professional antivirus or endpoint protection software.

---

## Security Notice

SENTINEL is an educational cybersecurity project developed for learning and demonstration purposes.

**Important:** Keep Windows Defender or another trusted security solution enabled. Do not rely on SENTINEL as your only antivirus protection.

Use harmless test files when evaluating the application.

---

## Future Improvements

- Expanded malware signature database.
- Threat intelligence integration.
- Improved detection capabilities.
- Enhanced monitoring and alerting.
- Additional security analysis features.
- Further Windows compatibility testing.

---

## Developer

**Project:** SENTINEL Antivirus  
**Category:** Cybersecurity / Desktop Security Application  
**Language:** Python  
**Platform:** Windows x64

---

## Repository

GitHub: https://github.com/Manesh-Darde/SENTINEL-ANTIVIRUS

**SENTINEL Antivirus — Learn. Detect. Protect.**
