# Building SENTINEL for Windows

The application is packaged as a portable, folder-based Windows x64 build.
Build it on 64-bit Windows with a 64-bit Python interpreter; PyInstaller does
not cross-compile Windows executables from another operating system or
architecture.

## Build

From the project root, activate the project virtual environment and install
the build tool:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install pyinstaller
python -m PyInstaller --clean --noconfirm SENTINEL.spec
```

The output is `dist\SENTINEL\SENTINEL.exe` plus its `_internal` runtime files.
The spec includes `data\signatures.json` and watchdog's importable modules; the
PyInstaller PySide6 hooks collect the Qt runtime and platform plugins.

Create the distributable archive from the project root:

```powershell
Compress-Archive -Path .\dist\SENTINEL -DestinationPath .\SENTINEL-Windows-x64.zip -Force
```

The ZIP contains the `SENTINEL` folder. Extract the complete folder before
launching `SENTINEL.exe`; do not move the executable out of `_internal`'s
parent folder. No development databases, tests, samples, or local secrets are
added to the build. The current source tree has no application icon asset, so
the executable uses the standard Windows icon.

## Writable data

In a frozen build, SENTINEL stores settings and scan history in
`%LOCALAPPDATA%\SENTINEL`, and quarantine metadata/payloads under
`%LOCALAPPDATA%\SENTINEL\quarantine`. The bundled signature JSON is read from
the application bundle and is not modified. In a source run, existing
development paths are retained.

## Validation

Run the project tests with `python -m pytest -q`. Test the package on a
Windows 10/11 x64 computer without Python by extracting the ZIP and launching
`SENTINEL.exe`. Verify that the application opens, the signature list loads,
and user data is created under `%LOCALAPPDATA%\SENTINEL`. A build made on a
machine with Python installed does not by itself prove the no-Python scenario;
test on a clean Windows environment before release.
