Nandy Attack — Desktop UI Guide
================================

This file documents the new desktop management interface (`ui_app.py`) for the Nandy Attack security
project and explains how it works, how to install/run it, and how to troubleshoot common problems.

Overview
--------
- `ui_app.py` is a separate, non-destructive desktop frontend for the existing Python backend.
- The UI communicates with the backend only via local subprocess/service calls: it launches `main.py`
  as a child process and reads stdout/stderr to surface status, logs, and alerts.
- All configuration, logs, and installer data are written to user-selected directories and a small
  application data folder (user-level) to avoid modifying the backend source or logic.

Design goals
------------
- Keep the backend unchanged — the UI acts as a management layer that uses the existing CLI script.
- Professional, fast, and lightweight blue & white theme (`ui_theme.qss`).
- Secure handling of user data and permissions — installation paths are validated and files are
  written with restrictive permissions where the OS supports them.

What the UI provides
--------------------
- Secure Installation Wizard
  - Select install directory
  - Configure startup options (auto-launch, auto-start service)
  - Choose protection modules to enable by default
  - System compatibility checks (Python version, admin/Npcap availability)
  - Writes a small `installer_state.json` and configuration to the chosen directory

- Management Dashboard
  - Left navigation: Dashboard, Protection, Firewall Rules, Threat Logs, System Monitor, Settings, Updates
  - Top status cards: Protection Status, Threat Activity, Service Status, Firewall Health
  - Active Threats, Blocked IPs, Firewall Rules table, Notifications, and Service Log
  - Start / Stop / Restart the backend protection service from Settings

How it communicates with the backend
------------------------------------
- The UI launches `main.py` using the active Python interpreter (same environment where the UI runs):

  - Start command: `python main.py --iface auto --threshold 0.75 --window 5 --warmup 200 --cooldown 2.0 --bpf-filter ip`

- Stdout is read in real-time; the UI extracts status lines (e.g., `pkts=`, `alerts=`, `uptime=`)
  and forwards human-readable lines into the Dashboard Service Log and Notifications.
- Alerts containing "ANOMALY DETECTED" are surfaced as notifications in the UI.
- The UI never modifies backend source files or injects runtime changes into the detector.

Installation & Run
------------------
1. Create a Python virtual environment and install dependencies:

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Unix / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

2. Launch the UI (it will prompt to run the installation wizard on first run):

```bash
python ui_app.py
```

3. Use the Installation Wizard to choose an install directory and default modules.
4. From `Settings`, click "Start Protection Service" to launch the backend (`main.py`).

Notes on permissions and system integration
------------------------------------------
- The installer validates that the chosen install directory is writable. If it is not, select
  a directory where your user has write access or run the installer from an elevated prompt.
- On non-Windows systems, configuration files are created with `0o600` permissions where possible.
- For full Layer-2 packet capture on Windows, Npcap (WinPcap compatibility) is recommended. If Npcap
  is not available, Scapy may fall back to raw L3 sockets, which often require Administrator privileges.

Troubleshooting
---------------
- Unicode / encoding errors in the Service Log (Windows CP1252): the backend prints colorized
  terminal output using `colorama`. If you see `UnicodeEncodeError: 'charmap' codec can't encode`:
  - Ensure the UI/console uses UTF-8, or run the UI in a terminal that supports UTF-8.
  - Optionally remove color output in the backend by editing the startup options (not required).

- Backend fails to start:
  - Confirm you are running in the same Python environment that has `scapy`, `river`, and `colorama` installed.
  - Inspect the Service Log in the UI for the first error lines; they often indicate missing packages.

- Npcap / Admin issues (Windows):
  - Install Npcap from https://nmap.org/npcap/ and reboot.
  - Or run the UI as Administrator to allow L3 socket capture fallback.

Secure operation notes
----------------------
- The UI stores only minimal configuration and forwards backend stdout/stderr. It does not send
  telemetry externally and by default stores logs and configs in the user-selected directory.
- For enterprise deployments, place the install dir on secure storage with strict ACLs and
  limit who can start/stop the background service.

Files and locations
-------------------
- UI entry point: `ui_app.py`
- UI theme: `ui_theme.qss`
- Installer state (user data): `%LOCALAPPDATA%/nandy_attack_ui/installer_state.json` (Windows) or
  `~/.local/share/nandy_attack_ui/installer_state.json` (Unix-like)
- Per-install config: `<install-dir>/nandy_attack_ui_config.json`
- Service logs: `<install-dir>/logs/` (created at install)

Extending the UI
----------------
- The UI is intentionally decoupled. If you add a backend API or local REST endpoint later, modify
  `BackendServiceBridge` to call it instead of launching `main.py` as a subprocess.
- The frontend is built with PySide6 and uses a single stylesheet `ui_theme.qss` for easy restyling.

Support
-------
If you need help integrating the UI with a custom backend branch, or want a packaged installer
(MSI / DMG), I can help prepare a cross-platform installer and system-service integration.


Changelog
---------
- v1.0 — Initial UI: secure installer, dashboard, service bridge, and theme


Credits
-------
UI helper and theme by the project maintainer.

Packaging & service helpers
---------------------------
The `packaging/` directory includes helper scripts and a guide to create installers and
run the backend as a system service:

- `packaging/windows_install_service.ps1` — PowerShell helper that copies files, creates logs, and
  registers the backend as a Windows service using `nssm.exe` (recommended) or `sc.exe`.
- `packaging/linux_install_service.sh` — Installer helper that copies files and installs a
  `systemd` unit to run the backend as a service.
- `packaging/build_pyinstaller.sh` — Helper script to create single-file executables using PyInstaller.
- `packaging/windows_inno.iss` — Inno Setup installer template for Windows packaging.
- `packaging/build_windows_installer.ps1` — Build helper for the Windows installer.
- `packaging/linux_package.sh` — Linux packaging helper that produces a deployable tarball.
- `packaging/linux_deb_build.sh` — Debian package build helper for Linux deployment.
- `packaging/README_PACKAGE.md` — Packaging & service integration guide (detailed steps and notes).

Use these scripts to produce enterprise installers or to register the backend as a managed service.
