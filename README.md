# Edge-AI Predictive Cybersecurity Mesh

A self-contained, streaming network anomaly detection pipeline using Scapy and River.

## Architecture

- Raw packets captured via Scapy
- Per-source sliding window aggregation in `PacketStore`
- Features extracted:
  - `pkt_rate`
  - `mean_size`
  - `max_size`
  - `min_size`
  - `size_range`
  - `total_bytes`
- Online anomaly detection with `river.anomaly.HalfSpaceTrees`
- Threshold-based alerts with per-source cooldown

## Requirements

```bash
pip install scapy river colorama
```

## Run

```bash
python main.py --iface wlan0 --threshold 0.80 --window 10 --warmup 200 --cooldown 2.0
```

On Windows, if no libpcap provider is available, the script falls back to an L3 socket capture mode.

### Windows / Npcap

- This project can use Npcap on Windows to provide libpcap/WinPcap functionality required for full Layer-2 sniffing.
- If Npcap is not installed, Scapy will attempt a Layer-3 (L3) raw socket fallback which may require Administrator privileges.

Install Npcap:

1. Download the Npcap installer from the official site: https://nmap.org/npcap/
2. Run the installer and enable the option "Install Npcap in WinPcap API-compatible Mode" if you need compatibility.
3. Reboot if required, then run the script from an elevated terminal (Administrator) if L3 sockets are still blocked.

If you prefer to require Npcap on startup (fail fast), run with `--require-npcap` and the script will exit if L3/raw capture is unavailable.

## CLI options

- `--iface`: network interface to sniff (default: auto)
- `--threshold`: anomaly score threshold [0–1]
- `--window`: rolling feature window in seconds
- `--warmup`: packets to ingest before alerts begin
- `--cooldown`: minimum seconds between repeated alerts from the same source
- `--bpf-filter`: BPF capture filter (default: `ip`)
