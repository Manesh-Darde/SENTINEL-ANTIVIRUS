# SENTINEL Windows Build and Test Report

## Build result

- Status: successful folder-based build.
- Target: Windows x64; built on Windows 11 x64.
- Python: 3.15.3 x64.
- PyInstaller: 6.22.3.
- Executable: `dist\SENTINEL\SENTINEL.exe`.
- Archive: `SENTINEL-Windows-x64.zip` (48,989,429 bytes; 176 entries).
- The executable is a 64-bit PE (`0x8664`).
- The ZIP contains the executable, PyInstaller `_internal` files, the signature
  database, and Qt's Windows platform plugin. It contains no SQLite databases.
- No application icon asset exists in the source tree; the executable uses the
  standard Windows icon.

## Validation performed

- Before changes: 60 tests, 59 passed and 1 failed. The failing monitoring
  restart test reused a persisted folder that a prior test had deleted.
- After changes: `python -m pytest -q` — 62 passed, 0 failed. This includes
  two focused app-path tests.
- Built and launched the packaged executable separately from the source
  application. It remained running with the Qt offscreen platform and created
  settings, history, and quarantine SQLite databases in an isolated
  `%LOCALAPPDATA%\SENTINEL` directory.
- Repeated the packaged launch with `PATH` restricted to Windows
  `System32` (no Python executable on `PATH`); startup and database creation
  succeeded.
- Verified the three packaged databases contain their expected tables and
  accept write transactions.
- Verified the ZIP contains `SENTINEL.exe`, `data\signatures.json`, and
  `qwindows.dll`, and does not contain `.db`, `.sqlite`, or `.sqlite3` files.
- The prior QThread shutdown warning was not reproduced in the recorded test
  output.

## Limits

- The host has Python installed; restricting `PATH` is not equivalent to
  testing on a clean Windows installation with no Python. A clean-machine
  Windows 10/11 launch remains a release check.
- Packaged validation covered startup and writable databases, not interactive
  packaged scan/quarantine workflows. The complete feature test suite passed
  against the source application.
- Windows 10 was not available for testing.
- The earlier audit's recorded result (58 passed, 2 failed) differs from this
  run's measured baseline (59 passed, 1 failed). The monitoring restart failure
  was reproducible and corrected; no additional baseline failure reproduced.

## Changes made for packaging

- Added `app_paths.py` to resolve bundled resources and frozen-app storage.
- Updated signature lookup and the default settings/history/quarantine paths so
  frozen builds use the bundle for signatures and `%LOCALAPPDATA%\SENTINEL`
  for writable data. Source-run paths remain unchanged.
- Updated monitoring to exclude the frozen application's user-data output
  directory.
- Updated monitoring startup to ask for a replacement folder when its saved
  folder no longer exists.
- Added `SENTINEL.spec`, `PACKAGING.md`, and the focused app-path tests.

The pre-existing worktree change to `data\signatures.json` was not made for
this packaging task; the current file was included in the build.
