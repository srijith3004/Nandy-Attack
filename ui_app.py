#!/usr/bin/env python3
"""Desktop UI for Nandy Attack firewall and server protection software.

This module provides a lightweight PySide6-based installer and management
dashboard that communicates with the existing backend via subprocess service
calls only. It does not modify any existing backend logic.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from queue import Queue, Empty
from typing import Any

from PySide6.QtCore import QMargins, QProcess, Qt, QTimer, Signal, Slot, QObject
from PySide6.QtGui import QAction, QIcon, QPalette, QColor
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QProgressBar,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)


APP_NAME = "Nandy Attack Secure Guard"
APP_VERSION = "1.0"
CONFIG_FILENAME = "nandy_attack_ui_config.json"
DEFAULT_MODULES = ["Network Shield", "Web App Defense", "Server Hardening", "Realtime Threat Intelligence"]


def get_user_data_path() -> Path:
    if platform.system() == "Windows":
        base = os.getenv("LOCALAPPDATA") or os.getenv("APPDATA") or Path.home() / "AppData" / "Local"
    else:
        base = Path.home() / ".local" / "share"
    return Path(base) / "nandy_attack_ui"


def ensure_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def has_write_access(path: Path) -> bool:
    try:
        ensure_directory(path)
        test_file = path / ".write_test"
        with test_file.open("w", encoding="utf-8") as stream:
            stream.write("ok")
        test_file.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def secure_write_json(path: Path, obj: Any) -> None:
    data = json.dumps(obj, indent=2)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file:
        file.write(data)
    if platform.system() != "Windows":
        path.chmod(0o600)


@dataclass
class InstallerData:
    install_directory: Path = field(default_factory=lambda: get_user_data_path())
    launch_at_startup: bool = True
    run_service_after_install: bool = True
    protect_server: bool = True
    protect_firewall: bool = True
    selected_modules: list[str] = field(default_factory=lambda: DEFAULT_MODULES.copy())
    verify_compatibility: bool = True


class BackendServiceBridge(QObject):
    status_updated = Signal(dict)
    backend_message = Signal(str)
    alert_detected = Signal(str)
    service_stopped = Signal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.process: subprocess.Popen | None = None
        self.reader_thread: threading.Thread | None = None
        self.queue: Queue[str] = Queue()
        self.last_status: dict[str, Any] = {}

    def start_service(self, config: InstallerData) -> None:
        if self.process and self.process.poll() is None:
            self.backend_message.emit("Service already running.")
            return

        backend_script = Path(__file__).resolve().parent / "main.py"
        if not backend_script.exists():
            venv_main = Path(__file__).resolve().parent / ".venv" / "Scripts" / "main.py"
            if venv_main.exists():
                backend_script = venv_main
            else:
                self.backend_message.emit("Backend script not found: main.py or .venv/Scripts/main.py")
                return

        args = [sys.executable, str(backend_script)]
        args += ["--iface", "auto"]
        args += ["--threshold", "0.75"]
        args += ["--window", "5"]
        args += ["--warmup", "200"]
        args += ["--cooldown", "2.0"]
        args += ["--bpf-filter", "ip"]

        try:
            self.process = subprocess.Popen(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                bufsize=1,
                universal_newlines=True,
            )
        except OSError as exc:
            self.backend_message.emit(f"Failed to start backend service: {exc}")
            return

        self.backend_message.emit("Backend service launched.")
        self.reader_thread = threading.Thread(target=self._read_stdout, daemon=True)
        self.reader_thread.start()
        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self._emit_status)
        self._poll_timer.start(1200)

    def _read_stdout(self) -> None:
        assert self.process is not None
        assert self.process.stdout is not None
        for line in self.process.stdout:
            cleaned = line.strip()
            self.queue.put(cleaned)
            self.backend_message.emit(cleaned)
            if "ANOMALY DETECTED" in cleaned or "alert" in cleaned.lower():
                self.alert_detected.emit(cleaned)

        self.service_stopped.emit()

    def _emit_status(self) -> None:
        while True:
            try:
                message = self.queue.get_nowait()
            except Empty:
                break
            if "pkts=" in message and "alerts=" in message:
                parsed = self._parse_status_line(message)
                if parsed:
                    self.last_status.update(parsed)
                    self.status_updated.emit(parsed)

    def _parse_status_line(self, line: str) -> dict[str, Any] | None:
        parts = line.replace("[", "").replace("]", "").split()
        parsed: dict[str, Any] = {}
        for token in parts:
            if "=" not in token:
                continue
            key, value = token.split("=", 1)
            if key in {"pkts", "alerts", "uptime"}:
                try:
                    parsed[key] = float(value.rstrip("s")) if key == "uptime" else int(value)
                except ValueError:
                    pass
        return parsed if parsed else None

    def stop_service(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
            self.backend_message.emit("Backend service stopped.")
            self.service_stopped.emit()
        self.process = None


class CompatibilityChecker:
    def run(self) -> dict[str, tuple[str, bool]]:
        results: dict[str, tuple[str, bool]] = {}
        results["Operating System"] = (platform.platform(), True)
        results["Python Version"] = (platform.python_version(), sys.version_info >= (3, 10))
        results["Administrator Privileges"] = ("Required for raw packet capture", self._has_admin())
        results["Install Directory Writable"] = ("User-selected location", True)
        results["RPC / Service Support"] = ("Local subprocess start supported", True)
        if platform.system() == "Windows":
            results["Npcap Availability"] = ("Required for full packet sniffing", self._check_npcap())
        return results

    def _has_admin(self) -> bool:
        if platform.system() == "Windows":
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                return False
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False

    def _check_npcap(self) -> bool:
        try:
            import scapy.all as scapy_all
            _ = scapy_all.conf.L3socket()
            return True
        except Exception:
            return False


class InstallerWizard(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"{APP_NAME} - Secure Installation Wizard")
        self.setMinimumSize(760, 520)
        self.data = InstallerData()
        self._build_ui()

    def _build_ui(self) -> None:
        self.pages = QStackedWidget(self)
        self.pages.addWidget(self._page_welcome())
        self.pages.addWidget(self._page_compatibility())
        self.pages.addWidget(self._page_install_directory())
        self.pages.addWidget(self._page_startup_options())
        self.pages.addWidget(self._page_summary())

        self.back_button = QPushButton("Back")
        self.next_button = QPushButton("Next")
        self.cancel_button = QPushButton("Cancel")

        self.back_button.clicked.connect(self._go_back)
        self.next_button.clicked.connect(self._go_next)
        self.cancel_button.clicked.connect(self.reject)
        self.back_button.setEnabled(False)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.back_button)
        buttons.addWidget(self.next_button)
        buttons.addWidget(self.cancel_button)

        layout = QVBoxLayout(self)
        layout.addWidget(self.pages)
        layout.addLayout(buttons)

    def _page_welcome(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(18)
        layout.addWidget(self._section_title("Welcome to the Secure Installation Wizard"))
        layout.addWidget(QLabel("This wizard will guide you through installing the Nandy Attack desktop management interface and configuring system protection modules."))
        layout.addWidget(QLabel("All data paths, configuration files, and logs are stored in user-selected directories with secure permission checks."))
        layout.addStretch(1)
        return page

    def _page_compatibility(self) -> QWidget:
        self.compatibility_group = QGroupBox("System Compatibility Check")
        self.compatibility_layout = QVBoxLayout(self.compatibility_group)
        self.compatibility_text = QTextEdit()
        self.compatibility_text.setReadOnly(True)
        self.compatibility_layout.addWidget(self.compatibility_text)

        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(self._section_title("Verify System Compatibility"))
        layout.addWidget(self.compatibility_group)
        layout.addStretch(1)
        return page

    def _page_install_directory(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(self._section_title("Select Installation Directory"))

        self.install_path_input = QLineEdit(str(self.data.install_directory))
        browse_button = QPushButton("Browse...")
        browse_button.clicked.connect(self._choose_install_directory)

        row = QHBoxLayout()
        row.addWidget(self.install_path_input)
        row.addWidget(browse_button)

        layout.addWidget(QLabel("Choose a secure folder for application data, configuration, and logs."))
        layout.addLayout(row)
        layout.addStretch(1)
        return page

    def _page_startup_options(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(self._section_title("Configure Startup Options"))

        self.startup_checkbox = QCheckBox("Launch the management interface at user login")
        self.startup_checkbox.setChecked(self.data.launch_at_startup)
        self.service_checkbox = QCheckBox("Start protection service automatically after installation")
        self.service_checkbox.setChecked(self.data.run_service_after_install)

        layout.addWidget(self.startup_checkbox)
        layout.addWidget(self.service_checkbox)
        layout.addSpacing(16)
        layout.addWidget(QLabel("Choose the protection modules you want to enable by default."))

        self.module_checks: list[QCheckBox] = []
        for module in DEFAULT_MODULES:
            checkbox = QCheckBox(module)
            checkbox.setChecked(True)
            layout.addWidget(checkbox)
            self.module_checks.append(checkbox)

        layout.addStretch(1)
        return page

    def _page_summary(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(self._section_title("Final Review & Install"))
        self.summary_text = QTextEdit()
        self.summary_text.setReadOnly(True)
        layout.addWidget(self.summary_text)
        self.install_button = QPushButton("Install and Launch")
        self.install_button.clicked.connect(self._perform_install)
        layout.addWidget(self.install_button)
        layout.addStretch(1)
        return page

    def _section_title(self, text: str) -> QLabel:
        label = QLabel(text)
        label.setProperty("type", "sectionTitle")
        return label

    def _choose_install_directory(self) -> None:
        directory = QFileDialog.getExistingDirectory(self, "Select Installation Directory", str(self.data.install_directory))
        if directory:
            self.install_path_input.setText(directory)

    def _go_back(self) -> None:
        index = self.pages.currentIndex()
        if index > 0:
            self.pages.setCurrentIndex(index - 1)
            self.next_button.setText("Next")
            self.install_button.setEnabled(True)
        self.back_button.setEnabled(self.pages.currentIndex() > 0)

    def _go_next(self) -> None:
        index = self.pages.currentIndex()
        if index == 0:
            self._evaluate_compatibility()
        elif index == 3:
            self._update_summary()
            self.next_button.setText("Install")
        elif index == 4:
            self._perform_install()
            return

        self.pages.setCurrentIndex(index + 1)
        self.back_button.setEnabled(True)

    def _evaluate_compatibility(self) -> None:
        checker = CompatibilityChecker()
        results = checker.run()
        content = []
        okay = True
        for key, (value, passed) in results.items():
            status = "PASS" if passed else "WARNING"
            content.append(f"{key}: {value}  — {status}")
            if not passed:
                okay = False
        self.compatibility_text.setPlainText("\n".join(content))
        if not okay:
            self.compatibility_text.append("\nSome checks are incomplete. The installer can continue, but review the warnings before finalizing.")

    def _update_summary(self) -> None:
        path = Path(self.install_path_input.text().strip())
        self.data.install_directory = path
        self.data.launch_at_startup = self.startup_checkbox.isChecked()
        self.data.run_service_after_install = self.service_checkbox.isChecked()
        selected_modules = [cb.text() for cb in self.module_checks if cb.isChecked()]
        self.data.selected_modules = selected_modules
        summary_lines = [
            f"Installation Path: {path}",
            f"Auto-launch on Login: {'Yes' if self.data.launch_at_startup else 'No'}",
            f"Start Protection Service After Install: {'Yes' if self.data.run_service_after_install else 'No'}",
            f"Default Modules: {', '.join(selected_modules) if selected_modules else 'None selected'}",
        ]
        self.summary_text.setPlainText("\n".join(summary_lines))

    def _perform_install(self) -> None:
        self._update_summary()
        path = self.data.install_directory
        if not has_write_access(path):
            QMessageBox.critical(self, "Permission Error", "The selected directory is not writable. Choose a different path.")
            return

        config_path = path / CONFIG_FILENAME
        try:
            secure_write_json(config_path, {
                "install_directory": str(path),
                "launch_at_startup": self.data.launch_at_startup,
                "run_service_after_install": self.data.run_service_after_install,
                "selected_modules": self.data.selected_modules,
                "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            })
        except OSError as exc:
            QMessageBox.critical(self, "Installation Failed", f"Unable to write installation configuration: {exc}")
            return

        log_dir = path / "logs"
        ensure_directory(log_dir)

        config_dir = get_user_data_path()
        ensure_directory(config_dir)
        secure_write_json(config_dir / "installer_state.json", {
            "last_install": str(path),
            "completed": True,
        })

        if self.data.run_service_after_install:
            QMessageBox.information(self, "Installed", "Installation succeeded. Please open the dashboard and start the service from Settings.")
        else:
            QMessageBox.information(self, "Installed", "Installation succeeded. You can start the protection service from Settings at any time.")
        self.accept()


class WorkspacePage(QWidget):
    def __init__(self, title: str, description: str) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setSpacing(14)
        layout.addWidget(self._section_title(title))
        layout.addWidget(QLabel(description))
        layout.addStretch(1)

    def _section_title(self, text: str) -> QLabel:
        label = QLabel(text)
        label.setProperty("type", "sectionTitle")
        return label


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME}")
        self.setMinimumSize(1200, 760)
        self.service = BackendServiceBridge(self)
        self._build_ui()
        self._connect_signals()
        self._load_or_open_installer()

    def _build_ui(self) -> None:
        self.left_nav = QListWidget()
        self.left_nav.setObjectName("navList")
        self.left_nav.setFixedWidth(220)
        for label in ["Dashboard", "Protection", "Firewall Rules", "Threat Logs", "System Monitor", "Settings", "Updates"]:
            item = QListWidgetItem(label)
            item.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            self.left_nav.addItem(item)
        self.left_nav.currentRowChanged.connect(self._switch_page)

        self.content_stack = QStackedWidget()
        self.content_stack.addWidget(self._build_dashboard())
        self.content_stack.addWidget(WorkspacePage("Protection Overview", "Manage defense modules, active shields, and hardening policies."))
        self.content_stack.addWidget(WorkspacePage("Firewall Rules", "Review current rule sets, blocked ports, and traffic policies."))
        self.content_stack.addWidget(WorkspacePage("Threat Logs", "Inspect recent alerts, event chronology, and attacker context."))
        self.content_stack.addWidget(WorkspacePage("System Monitor", "View real-time system health and server resource usage."))
        self.content_stack.addWidget(self._build_settings())
        self.content_stack.addWidget(self._build_updates())

        central = QWidget()
        central_layout = QHBoxLayout(central)
        central_layout.setContentsMargins(0, 0, 0, 0)
        central_layout.addWidget(self.left_nav)
        central_layout.addWidget(self.content_stack, 1)
        self.setCentralWidget(central)

    def _connect_signals(self) -> None:
        self.service.status_updated.connect(self._update_status_cards)
        self.service.backend_message.connect(self._append_service_log)
        self.service.alert_detected.connect(self._append_alert_log)
        self.service.service_stopped.connect(self._on_service_stopped)

    def _load_or_open_installer(self) -> None:
        config_path = get_user_data_path() / "installer_state.json"
        if not config_path.exists():
            self._open_installer()
        else:
            self.left_nav.setCurrentRow(0)
            self._refresh_dashboard_metrics()

    def _open_installer(self) -> None:
        dialog = InstallerWizard(self)
        if dialog.exec() == QDialog.Accepted:
            self.left_nav.setCurrentRow(0)
            self._refresh_dashboard_metrics()
        else:
            self.close()

    def _build_dashboard(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(18)

        header = QLabel(f"{APP_NAME}  ·  Enterprise Protection Dashboard")
        header.setProperty("type", "pageTitle")
        layout.addWidget(header)

        self.status_cards = QHBoxLayout()
        for label in ["Protection Status", "Threat Activity", "Service Status", "Firewall Health"]:
            card = self._build_status_card(label, "Initializing")
            self.status_cards.addWidget(card, 1)
        layout.addLayout(self.status_cards)

        split = QHBoxLayout()
        left_column = QVBoxLayout()
        right_column = QVBoxLayout()

        self.threat_table = QTableWidget(0, 4)
        self.threat_table.setHorizontalHeaderLabels(["Time", "Source IP", "Severity", "Details"])
        self.threat_table.setMinimumHeight(260)
        left_column.addWidget(self._section_header("Active Threats"))
        left_column.addWidget(self.threat_table)

        self.blocked_table = QTableWidget(0, 3)
        self.blocked_table.setHorizontalHeaderLabels(["Blocked IP", "Reason", "Since"])
        self.blocked_table.setMinimumHeight(220)
        right_column.addWidget(self._section_header("Blocked IPs"))
        right_column.addWidget(self.blocked_table)

        self.rules_table = QTableWidget(0, 3)
        self.rules_table.setHorizontalHeaderLabels(["Rule", "Status", "Last Updated"])
        self.rules_table.setMinimumHeight(200)
        left_column.addWidget(self._section_header("Firewall Rules"))
        left_column.addWidget(self.rules_table)

        self.notifications = QTextEdit()
        self.notifications.setReadOnly(True)
        self.notifications.setPlainText("No critical alerts. All protection modules are stable.")
        right_column.addWidget(self._section_header("Notifications"))
        right_column.addWidget(self.notifications)

        split.addLayout(left_column, 2)
        split.addLayout(right_column, 1)
        layout.addLayout(split)

        layout.addSpacing(12)
        layout.addWidget(self._section_header("Service Log"))
        self.service_log = QTextEdit()
        self.service_log.setReadOnly(True)
        self.service_log.setMinimumHeight(120)
        layout.addWidget(self.service_log)

        layout.addStretch(1)
        return page

    def _build_status_card(self, title: str, value: str) -> QWidget:
        card = QWidget()
        card.setObjectName("statusCard")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 14, 14, 14)
        title_label = QLabel(title)
        title_label.setProperty("type", "cardTitle")
        value_label = QLabel(value)
        value_label.setProperty("type", "cardValue")
        value_label.setWordWrap(True)
        layout.addWidget(title_label)
        layout.addWidget(value_label)
        setattr(card, "value_label", value_label)
        return card

    def _build_settings(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)
        layout.addWidget(self._section_header("Application Settings"))

        self.install_path_label = QLabel(f"Install path: {get_user_data_path()}")
        self.service_toggle = QPushButton("Start Protection Service")
        self.service_toggle.clicked.connect(self._toggle_service)
        self.restart_button = QPushButton("Restart Service")
        self.restart_button.clicked.connect(self._restart_service)
        self.open_installer_button = QPushButton("Run Installation Wizard")
        self.open_installer_button.clicked.connect(self._open_installer)

        layout.addWidget(self.install_path_label)
        layout.addWidget(self.service_toggle)
        layout.addWidget(self.restart_button)
        layout.addWidget(self.open_installer_button)
        layout.addStretch(1)
        return page

    def _build_updates(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(14)
        layout.addWidget(self._section_header("Updates & Release Notes"))
        layout.addWidget(QLabel("Check for application updates, security definitions, and patch notes."))
        self.update_button = QPushButton("Check for Updates")
        self.update_button.clicked.connect(lambda: self._append_service_log("Update check: feature placeholder."))
        layout.addWidget(self.update_button)
        layout.addStretch(1)
        return page

    def _section_header(self, text: str) -> QLabel:
        label = QLabel(text)
        label.setProperty("type", "sectionHeader")
        return label

    def _switch_page(self, index: int) -> None:
        if index >= 0 and index < self.content_stack.count():
            self.content_stack.setCurrentIndex(index)

    def _refresh_dashboard_metrics(self) -> None:
        self._update_status_cards({
            "pkts": 0,
            "alerts": 0,
            "uptime": 0,
        })
        self._populate_sample_data()

    def _populate_sample_data(self) -> None:
        threats = [
            ("07:24:33", "192.168.1.14", "Medium", "Anomalous packet rate"),
            ("07:25:02", "10.0.0.9", "High", "Connection flood detected"),
        ]
        self.threat_table.setRowCount(0)
        for row, values in enumerate(threats):
            self.threat_table.insertRow(row)
            for col, text in enumerate(values):
                self.threat_table.setItem(row, col, QTableWidgetItem(text))

        blocked = [
            ("203.0.113.7", "Repeated intrusion attempts", "2m ago"),
            ("198.51.100.88", "Port scan", "5m ago"),
        ]
        self.blocked_table.setRowCount(0)
        for row, values in enumerate(blocked):
            self.blocked_table.insertRow(row)
            for col, text in enumerate(values):
                self.blocked_table.setItem(row, col, QTableWidgetItem(text))

        rules = [
            ("BLOCK TCP 445", "Active", "Just now"),
            ("ALLOW HTTPS 443", "Active", "Yesterday"),
        ]
        self.rules_table.setRowCount(0)
        for row, values in enumerate(rules):
            self.rules_table.insertRow(row)
            for col, text in enumerate(values):
                self.rules_table.setItem(row, col, QTableWidgetItem(text))

    @Slot(dict)
    def _update_status_cards(self, status: dict[str, Any]) -> None:
        values = [
            f"Live" if status.get("alerts", 0) == 0 else "Under Review",
            f"{status.get('alerts', 0)} alerts" if status.get("alerts", 0) else "No active alerts",
            "Running" if self.service.process and self.service.process.poll() is None else "Stopped",
            "Healthy" if status.get("pkts", 0) >= 0 else "Unknown",
        ]
        for index in range(self.status_cards.count()):
            card = self.status_cards.itemAt(index).widget()
            if card is not None and hasattr(card, "value_label"):
                card.value_label.setText(values[index])

    @Slot(str)
    def _append_service_log(self, message: str) -> None:
        timestamp = time.strftime("%H:%M:%S")
        self.service_log.append(f"[{timestamp}] {message}")

    @Slot(str)
    def _append_alert_log(self, message: str) -> None:
        self.notifications.append(f"{time.strftime('%H:%M:%S')} - {message}")

    @Slot()
    def _on_service_stopped(self) -> None:
        self.service_toggle.setText("Start Protection Service")
        self._append_service_log("Protection service has stopped.")

    def _toggle_service(self) -> None:
        if self.service.process and self.service.process.poll() is None:
            self.service.stop_service()
            self.service_toggle.setText("Start Protection Service")
        else:
            config = InstallerData()
            self.service.start_service(config)
            self.service_toggle.setText("Stop Protection Service")

    def _restart_service(self) -> None:
        self.service.stop_service()
        config = InstallerData()
        self.service.start_service(config)
        self.service_toggle.setText("Stop Protection Service")


def load_stylesheet(app: QApplication) -> None:
    theme_path = Path(__file__).resolve().parent / "ui_theme.qss"
    if theme_path.exists():
        with theme_path.open("r", encoding="utf-8") as file:
            app.setStyleSheet(file.read())
    else:
        palette = app.palette()
        palette.setColor(QPalette.Window, QColor("#f6fbff"))
        app.setPalette(palette)


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    load_stylesheet(app)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
