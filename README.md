# SENTINEL ANTIVIRUS

**A Python-based desktop antivirus and file monitoring application for Windows.**

SENTINEL is a cybersecurity project developed using Python and PySide6. It provides a graphical interface for scanning files, identifying known file signatures, monitoring folders, managing quarantined files, and reviewing scan history.

## Features

- **Dashboard:** Dark red-and-black interface with security statistics.
- **Quick Scan:** Scan selected target locations.
- **Custom Scan:** Scan user-selected locations.
- **File Scanner:** Independently scan individual files.
- **SHA-256 Detection:** Calculate file hashes and compare them against a local signature database.
- **Real-Time Monitoring:** Monitor selected folders for file activity.
- **Quarantine Management:** Manage files placed in quarantine.
- **Scan History:** Store and review previous scan records.
- **Settings:** Configure application preferences and exclusions.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application |
| PySide6 | Desktop GUI |
| SQLite | Local data storage |
| JSON | Signature database and configuration |
| Watchdog | File-system monitoring |
| SHA-256 | File hashing |
| Pytest | Testing |

## Project Structure

```text
SENTINEL-ANTIVIRUS/
│
├── data/
│   └── signatures.json
│
├── history/
├── monitoring/
├── pyshield/
│   └── ui/
├── quarantine/
├── samples/
├── scanner/
├── settings/
├── tests/
│
├── main.py
├── requirements.txt
├── SENTINEL_AUDIT_REPORT.txt
└── README.md
```

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/Manesh-Darde/SENTINEL-ANTIVIRUS.git
```

### 2. Open the Project Folder

```bash
cd SENTINEL-ANTIVIRUS
```

### 3. Create a Virtual Environment

```bash
python -m venv .venv
```

### 4. Activate the Environment (Windows PowerShell)

```powershell
.\.venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run SENTINEL

```bash
python main.py
```

## Detection Method

SENTINEL currently uses SHA-256 hash-based detection.

The scanner calculates a file's SHA-256 hash and compares it with entries in the local JSON signature database.

Possible scan results include:

- **DETECTED:** A matching signature was found.
- **NO_KNOWN_MATCH:** No matching signature was found in the local database.
- **ERROR:** The file could not be scanned successfully.
- **EXCLUDED:** The file was excluded according to application settings.

**Important:** NO_KNOWN_MATCH does not guarantee that a file is safe. The current detection engine is based on known local signatures and does not provide comprehensive malware detection.

## Testing Status

The project has an automated test suite covering its main components.

**Latest recorded test results (22 December 2026):**

- Total tests: 60
- Passed: 58
- Failed: 2

Two monitoring-related tests currently require further investigation. A QThread shutdown warning was also observed.

Testing and debugging are ongoing.

## Security Limitations

- Detection currently relies on local SHA-256 signatures.
- Unknown or modified malware may not be detected.
- No cloud-based threat intelligence integration is currently implemented.
- This project is intended for educational and development purposes.
- It should not replace a professional antivirus or endpoint protection solution.

## Future Improvements

- Improve malware detection capabilities.
- Expand the signature database.
- Resolve monitoring and thread-management test failures.
- Add additional security analysis features.
- Improve reporting and logging.
- Package the application as a Windows executable.

## Project Information

**Project Name:** SENTINEL ANTIVIRUS  
**Language:** Python  
**Platform:** Windows  
**Project Type:** Cybersecurity / Desktop Application

## Author

**Manesh Darde**

GitHub: https://github.com/Manesh-Darde

---

*Developed as a cybersecurity learning and development project.*
