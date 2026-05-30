# Nandy Attack — Edge-AI Predictive Cybersecurity Mesh

A self-contained, streaming network anomaly detection pipeline using Scapy and River. Includes a modern desktop UI for management and monitoring, plus built-in Windows service support.

## What it does

Captures network traffic in real-time, detects anomalies using machine learning, and alerts you to suspicious activity.

- **Online anomaly detection** with `river.anomaly.HalfSpaceTrees`
- **Per-source packet aggregation** with sliding-window features
- **Real-time dashboards** via PySide6 desktop UI
- **Windows service support** using native `sc.exe`
- **Linux systemd integration** for server deployment
- **Zero-cost distribution** — free, open-source, automated builds

---

## Quick Start

### Option A: Run the Desktop UI (easiest)

**Requirements:**
- Python 3.10+
- Windows 10+ or Linux with X11/Wayland

**Steps:**
```bash
git clone <your-repo-url>
cd "Nandy Attack"
python -m venv venv
venv\Scripts\activate        # Windows
# or
source venv/bin/activate      # Linux

pip install -r requirements.txt
python ui_app.py
```

The UI will:
- Launch a setup wizard on first run
- Let you choose where to install files
- Configure the backend service
- Open a dashboard for monitoring

### Option B: Run the Backend CLI (advanced)

**Requirements:**
- Python 3.10+
- Administrator/root access (for packet capture)
- Npcap on Windows (optional, for full packet capture)

**Steps:**
```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python main.py --iface wlan0 --threshold 0.80 --window 10 --warmup 200 --cooldown 2.0
```

---

## Installation paths

### Windows

#### 1. Desktop UI (recommended for single user)
```bash
python ui_app.py
```
The installer wizard guides you through setup.

#### 2. Standalone executables (for sharing)
Build standalone `.exe` files without Python:
```bash
pip install pyinstaller
cd packaging
.\build_pyinstaller.sh both
```
Find `ui_app.exe` and `main.exe` in `packaging/dist/`.

#### 3. Build a free NSIS installer (optional)
Use NSIS to bundle the built executables into a single installer EXE.
```powershell
# Install NSIS from https://nsis.sourceforge.io/
cd packaging
makensis.exe windows_installer.nsi
```
This creates `NandyAttackInstaller.exe` in the `packaging` folder.

#### 4. Build a release ZIP package (recommended if NSIS is not available)
If you cannot install NSIS, build a free ZIP release package instead:
```powershell
cd packaging
powershell -ExecutionPolicy Bypass -File .\build_windows_release.ps1 -ReleaseVersion 1.0.0
```
This creates a ZIP file under `packaging\release\`, such as `nandyattack-windows-1.0.0.zip`.

#### 5. Install as Windows Service (for servers)
Run the backend as an automatic Windows service:
```powershell
# Run in Administrator PowerShell
python main.py --iface eth0
# Then in another admin terminal:
sc.exe create NandyAttackService binPath= "C:\path\to\main.exe" start= auto
sc.exe start NandyAttackService
```

Or use the provided helper:
```powershell
cd packaging
.\windows_install_service.ps1 -InstallDir "C:\ProgramData\NandyAttack"
```
If `nssm.exe` is not available, the helper will fall back to `sc.exe` automatically.

### Linux

#### 1. Desktop UI (single user)
```bash
python ui_app.py
```

#### 2. Standalone executables (for sharing)
```bash
pip install pyinstaller
cd packaging
./build_pyinstaller.sh both
```
Find `ui_app` and `main` in `packaging/dist/`.

#### 3. Install as systemd service (for servers)
```bash
sudo packaging/linux_install_service.sh /opt/nandy_attack nandyattack
sudo systemctl start nandy-attack-backend
sudo systemctl status nandy-attack-backend
```

#### 4. Debian package (for distribution)
```bash
cd packaging
sudo ./linux_deb_build.sh /opt/nandy_attack nandyattack 1.0
sudo dpkg -i nandyattack_1.0_amd64.deb
```

---

## Backend CLI Options

Use these when running `python main.py`:

- `--iface <name>`: network interface to monitor (default: auto-detect)
- `--threshold <0-1>`: anomaly sensitivity (default: 0.80)
- `--window <seconds>`: rolling feature window (default: 10)
- `--warmup <packets>`: packets to ingest before alerting (default: 200)
- `--cooldown <seconds>`: minimum time between alerts per source (default: 2.0)
- `--bpf-filter <filter>`: BPF packet filter (default: `ip`)
- `--require-npcap`: fail if Npcap not available on Windows

**Example:**
```bash
python main.py --iface eth0 --threshold 0.75 --window 20 --warmup 500
```

---

## Desktop UI Features

Launch with `python ui_app.py`:

- **Installation Wizard** — choose install location, compatibility checks, module selection
- **Dashboard** — protection status, active threats, blocked IPs, firewall rules
- **Logs** — view backend activity and alerts
- **Notifications** — real-time security alerts
- **Settings** — start/stop backend service, configure thresholds, manage data
- **Modern theme** — enterprise-grade blue/white cybersecurity design

---

## Architecture

- **Packet capture** via Scapy (libpcap/Npcap)
- **Per-source aggregation** with sliding-window `PacketStore`
- **Feature extraction:** `pkt_rate`, `mean_size`, `max_size`, `min_size`, `size_range`, `total_bytes`
- **Anomaly detection** using `river.anomaly.HalfSpaceTrees` (online/incremental learning)
- **Threshold alerting** with per-source cooldown to avoid spam

---

## Dependencies

See `requirements.txt`:

```
scapy>=2.4
river>=0.13
colorama>=0.4
PySide6>=6.6
```

Install all at once:
```bash
pip install -r requirements.txt
```

---

## Network Capture Setup

### Windows

**Option 1: Npcap (recommended for full packet capture)**
- Download from: https://nmap.org/npcap/
- Install and enable "WinPcap API-compatible Mode"
- Reboot if prompted
- Run from Administrator PowerShell

**Option 2: No Npcap (L3 fallback)**
- Scapy will use raw sockets (Layer-3 only)
- Still requires Administrator privileges
- Run from Administrator PowerShell

### Linux

Install libpcap development headers:
```bash
# Debian/Ubuntu
sudo apt-get install libpcap-dev

# Red Hat/CentOS
sudo yum install libpcap-devel
```

Run with `sudo` to capture packets:
```bash
sudo python main.py --iface eth0
```

---

## Building for Distribution

### Windows Standalone EXE

```bash
pip install pyinstaller
cd packaging
.\build_pyinstaller.sh both
```

Produces:
- `dist/ui_app.exe` (desktop UI)
- `dist/main.exe` (backend service)

### Linux Standalone Binaries

```bash
pip install pyinstaller
cd packaging
./build_pyinstaller.sh both
```

### Debian Package

```bash
cd packaging
sudo ./linux_deb_build.sh /opt/nandy_attack nandyattack 1.0
```

### Free GitHub Publishing

1. Create a GitHub repo and push your code
2. Build the executables/packages
3. Create a GitHub Release
4. Upload the built files to the release
5. Share the release link

No hosting cost, no license fees. Everything is free.

See `README_DEPLOYMENT.md` for detailed build and publishing steps.

---

## Troubleshooting

### "Permission denied" on Linux
- Run with `sudo python main.py`
- Or install as a systemd service with `sudo packaging/linux_install_service.sh ...`

### No packets captured on Windows
- Install Npcap from https://nmap.org/npcap/
- Or run from Administrator PowerShell for L3 fallback

### UI won't start
- Check Python version: `python --version` (should be 3.10+)
- Reinstall PySide6: `pip install --upgrade PySide6`
- Check logs in `~/.nandy_attack/` folder

### Backend service won't start
- Check service logs: `journalctl -u nandy-attack-backend -n 50` (Linux)
- Check event viewer (Windows)
- Ensure the backend executable or Python script path is correct

---

## Free & Open Source

- Published under an open license
- No licensing cost
- Free distribution via GitHub Releases
- Automated builds with GitHub Actions

For more info on deployment, packaging, and publishing, see:
- `README_DEPLOYMENT.md` — how to make and share installers
- `README_UI.md` — detailed UI usage guide
- `packaging/README_PACKAGE.md` — build and service integration
