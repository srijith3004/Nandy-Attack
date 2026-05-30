#!/usr/bin/env python3
"""
Edge-AI Predictive Cybersecurity Mesh
======================================
Real-time packet sniffing → feature extraction → online anomaly detection.

Requirements:
    pip install scapy river colorama

Run (requires root/admin for raw socket access):
    sudo python3 edge_ai_cyber_mesh.py [--iface eth0] [--threshold 0.75] [--window 5]
"""

import argparse
import collections
import time
import threading
from datetime import datetime
import platform
import sys

# Third-party
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, conf
except ImportError:
    raise SystemExit("Missing: pip install scapy")

try:
    from river import anomaly, preprocessing
except ImportError:
    raise SystemExit("Missing: pip install river")

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
except ImportError:
    # Graceful fallback – no colours
    class _NoColor:
        def __getattr__(self, _): return ""
    Fore = Style = _NoColor()

# Quick Windows / Npcap advisory check. This is non-fatal by default; use
# `--require-npcap` to make it mandatory.
if platform.system() == "Windows":
    try:
        # Try creating an L3 socket to detect whether raw L3 capture is usable.
        _test_sock = conf.L3socket()
        try:
            # close if possible
            _close = getattr(_test_sock, "close", None)
            if callable(_close):
                _close()
        except Exception:
            pass
    except OSError:
        print(
            f"{Fore.YELLOW}Notice: Windows raw L3 sockets unavailable. "
            "Install Npcap or run this script as Administrator to enable L3 capture. "
            "See README.md for installation steps." f"{Style.RESET_ALL}"
        )

# ──────────────────────────────────────────────
# Configuration defaults (override via CLI)
# ──────────────────────────────────────────────
DEFAULT_IFACE     = None          # None → Scapy picks the default interface
DEFAULT_THRESHOLD = 0.75          # Half-Space Trees anomaly score threshold
DEFAULT_WINDOW       = 5             # Rolling-window size (seconds) for rate features
DEFAULT_WARMUP       = 200           # Packets to learn before alerting
DEFAULT_COOLDOWN     = 2.0           # Seconds between repeat alerts for same src
DEFAULT_BPF_FILTER   = "ip"          # BPF filter string for packet capture
STATUS_HEARTBEAT     = 50            # Packets between status heartbeat prints

# ──────────────────────────────────────────────
# Shared state (thread-safe via deque + lock)
# ──────────────────────────────────────────────
class PacketStore:
    """Sliding-window store for per-source packet metadata."""
    def __init__(self, window_secs: float = DEFAULT_WINDOW):
        self.window   = window_secs
        self.lock     = threading.Lock()
        # src_ip → deque of (timestamp, size) tuples
        self._buckets: dict[str, collections.deque] = collections.defaultdict(
            lambda: collections.deque()
        )

    def add(self, src: str, size: int, ts: float) -> None:
        with self.lock:
            dq = self._buckets[src]
            dq.append((ts, size))
            cutoff = ts - self.window
            while dq and dq[0][0] < cutoff:
                dq.popleft()

    def features(self, src: str, ts: float) -> dict[str, float]:
        """Return feature dict for `src` at time `ts`."""
        with self.lock:
            dq = self._buckets[src]
            cutoff = ts - self.window
            recent = [(t, s) for t, s in dq if t >= cutoff]
        if not recent:
            return {}
        sizes = [s for _, s in recent]
        count = len(sizes)
        rate  = count / self.window
        return {
            "pkt_rate":    rate,
            "mean_size":   sum(sizes) / count,
            "max_size":    max(sizes),
            "min_size":    min(sizes),
            "size_range":  max(sizes) - min(sizes),
            "total_bytes": sum(sizes),
        }

# ──────────────────────────────────────────────
# Online anomaly model
# ──────────────────────────────────────────────
class AnomalyDetector:
    """
    Wraps River's HalfSpaceTrees (online, streaming, no labels needed).
    Optionally chains a StandardScaler for numeric stability.
    """
    def __init__(self, threshold: float, warmup_packets: int = DEFAULT_WARMUP):
        self.threshold      = threshold
        self.warmup_packets = warmup_packets
        self.scaler         = preprocessing.StandardScaler()
        self.model          = anomaly.HalfSpaceTrees(
            n_trees=25,
            height=8,
            window_size=50,
            seed=42,
        )
        self.n_seen         = 0

    def learn_and_score(self, features: dict[str, float]) -> float:
        """Update model and return anomaly score ∈ [0, 1]."""
        try:
            # River's `learn_one` can return the estimator or None depending on version.
            # Call learn_one and then transform_one on the scaler instance to be safe.
            self.scaler.learn_one(features)
            scaled = self.scaler.transform_one(features)
        except Exception as exc:
            # If scaling fails, avoid crashing the sniff loop — log and return benign score.
            print(f"Scaling error: {exc}")
            return 0.0

        try:
            score = self.model.score_one(scaled)
            self.model.learn_one(scaled)
            self.n_seen += 1
            return max(0.0, min(score, 1.0))
        except Exception as exc:
            print(f"Model error: {exc}")
            return 0.0

    @property
    def warmed_up(self) -> bool:
        return self.n_seen >= self.warmup_packets

# ──────────────────────────────────────────────
# Alert engine
# ──────────────────────────────────────────────
class AlertEngine:
    def __init__(self, cooldown: float = DEFAULT_COOLDOWN):
        self.cooldown   = cooldown
        self._last_seen: dict[str, float] = {}
        self._lock      = threading.Lock()
        self.total_pkts = 0
        self.total_alrt = 0

    def maybe_alert(self, src: str, score: float,
                    features: dict, proto: str) -> None:
        now = time.time()
        with self._lock:
            last = self._last_seen.get(src, 0)
            if now - last < self.cooldown:
                return
            self._last_seen[src] = now
            self.total_alrt += 1

        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        bar_len  = int(score * 20)
        bar      = "█" * bar_len + "░" * (20 - bar_len)
        feat_str = "  ".join(f"{k}={v:.1f}" for k, v in features.items())

        print(
            f"\n{Fore.RED}{'─'*60}\n"
            f"⚠  ANOMALY DETECTED  [{ts}]\n"
            f"{'─'*60}{Style.RESET_ALL}\n"
            f"  {Fore.YELLOW}SRC  :{Style.RESET_ALL} {src:<20}  "
            f"{Fore.CYAN}PROTO:{Style.RESET_ALL} {proto}\n"
            f"  {Fore.YELLOW}SCORE:{Style.RESET_ALL} {score:.4f}  "
            f"[{Fore.RED}{bar}{Style.RESET_ALL}]\n"
            f"  {Fore.YELLOW}FEATS:{Style.RESET_ALL} {feat_str}\n"
            f"{Fore.RED}{'─'*60}{Style.RESET_ALL}"
        )

    def tick(self) -> None:
        self.total_pkts += 1

# ──────────────────────────────────────────────
# Feature extraction helpers
# ──────────────────────────────────────────────
def extract_proto(pkt) -> str:
    if pkt.haslayer(TCP):  return "TCP"
    if pkt.haslayer(UDP):  return "UDP"
    if pkt.haslayer(ICMP): return "ICMP"
    return "OTHER"

# ──────────────────────────────────────────────
# Core pipeline
# ──────────────────────────────────────────────
class CyberMesh:
    def __init__(self,
                 iface: str | None,
                 threshold: float,
                 window: float,
                 warmup: int,
                 cooldown: float,
                 bpf_filter: str | None,
    ):
        self.iface      = iface
        self.threshold  = threshold
        self.store      = PacketStore(window)
        self.detector   = AnomalyDetector(threshold, warmup)
        self.alerts     = AlertEngine(cooldown)
        self.bpf_filter = bpf_filter
        self._start     = time.time()

    def _process(self, pkt) -> None:
        """Callback for each captured packet."""
        try:
            if not pkt.haslayer(IP):
                return

            src   = pkt[IP].src
            size  = len(pkt)
            ts    = time.time()
            proto = extract_proto(pkt)

            self.store.add(src, size, ts)
            self.alerts.tick()

            features = self.store.features(src, ts)
            if not features:
                return

            score = self.detector.learn_and_score(features)
        except Exception as exc:
            # Catch all errors in the callback to prevent Scapy from closing the socket.
            print(f"Packet processing error: {exc}")
            return

        # Status heartbeat every 50 packets
        if self.alerts.total_pkts % STATUS_HEARTBEAT == 0:
            elapsed = time.time() - self._start
            status = (
                f"{Fore.GREEN}[{datetime.now().strftime('%H:%M:%S')}]{Style.RESET_ALL} "
                f"pkts={self.alerts.total_pkts}  "
                f"alerts={self.alerts.total_alrt}  "
                f"uptime={elapsed:.0f}s  "
                f"{'LEARNING…' if not self.detector.warmed_up else 'LIVE'}"
            )
            print(status, end="\r", flush=True)

        if self.detector.warmed_up and score >= self.threshold:
            self.alerts.maybe_alert(src, score, features, proto)

    def run(self) -> None:
        print(
            f"\n{Fore.CYAN}{'═'*60}\n"
            f"  Edge-AI Predictive Cybersecurity Mesh  v1.0\n"
            f"{'═'*60}{Style.RESET_ALL}\n"
            f"  Interface : {self.iface or 'auto'}\n"
            f"  Threshold : {self.threshold}\n"
            f"  Window    : {self.store.window}s\n"
            f"  Warmup    : {self.detector.warmup_packets} packets\n"
            f"  Cooldown  : {self.alerts.cooldown}s\n"
            f"  BPF filter: {self.bpf_filter or 'none'}\n"
            f"  Model     : HalfSpaceTrees (online, unsupervised)\n"
            f"{Fore.CYAN}{'═'*60}{Style.RESET_ALL}\n"
            f"  {Fore.YELLOW}Sniffing… (Ctrl-C to stop){Style.RESET_ALL}\n"
        )
        try:
            sniff(
                iface=self.iface,
                prn=self._process,
                store=False,       # don't buffer — pure streaming
                filter=self.bpf_filter,
            )
        except RuntimeError as exc:
            error_text = str(exc).lower()
            if (
                "winpcap is not installed" in error_text
                or "no libpcap provider" in error_text
                or "sniffing and sending packets is not available at layer 2" in error_text
            ):
                print(f"\n{Fore.YELLOW}WinPcap/libpcap not available; falling back to L3 socket capture.{Style.RESET_ALL}")
                try:
                    opened_socket = conf.L3socket()
                except OSError as exc:
                    raise RuntimeError(
                        "Windows L3 raw sockets require Administrator privileges or Npcap installation. "
                        "Run this script as admin or install Npcap, then retry."
                    ) from exc
                sniff(
                    prn=self._process,
                    store=False,
                    lfilter=lambda pkt: pkt.haslayer(IP),
                    opened_socket=opened_socket,
                )
            else:
                raise
        except KeyboardInterrupt:
            elapsed = time.time() - self._start
            print(
                f"\n\n{Fore.CYAN}{'─'*60}\n"
                f"  Session Summary\n"
                f"{'─'*60}{Style.RESET_ALL}\n"
                f"  Total packets : {self.alerts.total_pkts}\n"
                f"  Total alerts  : {self.alerts.total_alrt}\n"
                f"  Duration      : {elapsed:.1f}s\n"
                f"  Avg pkt/s     : {self.alerts.total_pkts/elapsed:.1f}\n"
                f"{Fore.CYAN}{'─'*60}{Style.RESET_ALL}\n"
            )

# ──────────────────────────────────────────────
# CLI entry point
# ──────────────────────────────────────────────
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Edge-AI Predictive Cybersecurity Mesh",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--iface",     default=DEFAULT_IFACE,
                   help="Network interface to sniff (e.g. eth0, wlan0)")
    p.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD,
                   help="Anomaly score threshold [0–1]")
    p.add_argument("--window",    type=float, default=DEFAULT_WINDOW,
                   help="Rolling feature window in seconds")
    p.add_argument("--warmup",    type=int,   default=DEFAULT_WARMUP,
                   help="Packets to ingest before anomaly alerts begin")
    p.add_argument("--cooldown",  type=float, default=DEFAULT_COOLDOWN,
                   help="Cooldown seconds per source between repeated alerts")
    p.add_argument("--bpf-filter", default=DEFAULT_BPF_FILTER,
                   help="libpcap BPF filter string for capture")
    p.add_argument("--require-npcap", action="store_true",
                   help="On Windows: require Npcap/Admin for L3 capture (exit if unavailable)")
    return p.parse_args()


if __name__ == "__main__":
    args = parse_args()
    mesh = CyberMesh(
        iface      = args.iface,
        threshold  = args.threshold,
        window     = args.window,
        warmup     = args.warmup,
        cooldown   = args.cooldown,
        bpf_filter = args.bpf_filter,
    )
    mesh.run()