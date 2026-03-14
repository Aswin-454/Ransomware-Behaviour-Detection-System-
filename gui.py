# gui.py
import sys
import time
import subprocess
import threading
from datetime import datetime
from collections import deque

import pyqtgraph as pg
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout,
    QHBoxLayout, QLabel, QPushButton, QTextEdit,
    QFrame, QTableWidget, QTableWidgetItem,
    QHeaderView, QProgressBar, QDialog,
    QDialogButtonBox
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QObject
from PyQt6.QtGui import QColor, QKeySequence, QShortcut

from logger_setup      import setup_logger
from detection_engine  import DetectionEngine
from file_monitor      import start_file_monitor
from process_monitor   import start_process_monitor
from honeyfile_monitor import start_honeyfile_monitor
from response_engine   import ResponseEngine

MONITOR_PATH          = "test_folder"
PROCESS_POLL_INTERVAL = 2
RESPONSE_COOLDOWN     = 10
GRAPH_HISTORY         = 60

COL_BG         = "#1e1e2e"
COL_PANEL      = "#2a2a3e"
COL_BORDER     = "#3a3a5e"
COL_TEXT       = "#cdd6f4"
COL_MUTED      = "#6c7086"
COL_NORMAL     = "#a6e3a1"
COL_SUSPICIOUS = "#f9e2af"
COL_RANSOMWARE = "#f38ba8"
COL_ACCENT     = "#89b4fa"
COL_BTN        = "#313244"
COL_BTN_HOV    = "#45475a"
COL_SIM_BTN    = "#f38ba8"
COL_SIM_HOV    = "#eba0ac"
COL_CPU_LINE   = "#89dceb"
COL_FILE_LINE  = "#cba6f7"

pg.setConfigOption("background", COL_BG)
pg.setConfigOption("foreground", COL_MUTED)


# ── Signal bridge ──────────────────────────────────────────
class SignalBridge(QObject):
    log_received      = pyqtSignal(str, str)
    score_updated     = pyqtSignal(int, str)
    file_detected     = pyqtSignal(str, str, str)
    honeyfile_touched = pyqtSignal(str)
    cpu_sample        = pyqtSignal(float)
    file_event        = pyqtSignal()
    suspicious_popup  = pyqtSignal()


# ── Suspicious activity dialog ─────────────────────────────
class SuspiciousDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Suspicious Activity Detected")
        self.setFixedSize(420, 200)
        self.setWindowModality(Qt.WindowModality.ApplicationModal)
        self.setStyleSheet(f"""
            QDialog {{
                background: {COL_PANEL};
                color: {COL_TEXT};
                border: 2px solid {COL_SUSPICIOUS};
                border-radius: 10px;
            }}
            QLabel {{ color: {COL_TEXT}; border: none; }}
            QPushButton {{
                border-radius: 6px;
                padding: 8px 20px;
                font-weight: 600;
                font-size: 12px;
                border: none;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        title_row = QHBoxLayout()
        icon = QLabel("⚠")
        icon.setStyleSheet(
            f"color: {COL_SUSPICIOUS}; font-size: 28px; border: none;"
        )
        title_row.addWidget(icon)

        title = QLabel("Suspicious File Activity Detected")
        title.setStyleSheet(
            f"color: {COL_SUSPICIOUS}; font-size: 14px; "
            f"font-weight: 700; border: none;"
        )
        title_row.addWidget(title)
        title_row.addStretch()
        layout.addLayout(title_row)

        msg = QLabel(
            "Unusual file modification activity was detected.\n"
            "This may indicate a USB transfer, backup, or ransomware.\n\n"
            "Is this activity legitimate?"
        )
        msg.setStyleSheet(
            f"color: {COL_TEXT}; font-size: 12px; line-height: 1.6; border: none;"
        )
        msg.setWordWrap(True)
        layout.addWidget(msg)

        btn_row = QHBoxLayout()
        btn_row.addStretch()

        self.btn_yes = QPushButton("Yes, it's legitimate")
        self.btn_yes.setStyleSheet(f"""
            QPushButton {{ background: {COL_NORMAL}; color: #1e1e2e; }}
            QPushButton:hover {{ background: #94e2a1; }}
        """)
        self.btn_yes.clicked.connect(self.accept)

        self.btn_no = QPushButton("No, it's suspicious")
        self.btn_no.setStyleSheet(f"""
            QPushButton {{ background: {COL_RANSOMWARE}; color: #1e1e2e; }}
            QPushButton:hover {{ background: {COL_SIM_HOV}; }}
        """)
        self.btn_no.clicked.connect(self.reject)

        btn_row.addWidget(self.btn_yes)
        btn_row.addSpacing(8)
        btn_row.addWidget(self.btn_no)
        layout.addLayout(btn_row)


# ── Card panel ─────────────────────────────────────────────
class CardPanel(QFrame):
    def __init__(self, title: str, parent=None):
        super().__init__(parent)
        self.setStyleSheet(f"""
            QFrame {{
                background: {COL_PANEL};
                border: 1px solid {COL_BORDER};
                border-radius: 10px;
            }}
        """)
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(14, 12, 14, 12)
        self.layout.setSpacing(8)

        if title:
            t = QLabel(title.upper())
            t.setStyleSheet(f"""
                color: {COL_MUTED};
                font-size: 11px;
                font-weight: 600;
                letter-spacing: 1px;
                border: none;
            """)
            self.layout.addWidget(t)


# ── Main window ────────────────────────────────────────────
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Ransomware Detection System — Phase 2")
        self.setMinimumSize(1280, 820)
        self._apply_theme()

        self.bridge             = SignalBridge()
        self.last_response_time = 0.0
        self._monitors_started  = False
        self._popup_showing     = False
        self._is_fullscreen     = False

        self._graph_times       = deque(maxlen=GRAPH_HISTORY)
        self._cpu_values        = deque(maxlen=GRAPH_HISTORY)
        self._file_event_counts = deque(maxlen=GRAPH_HISTORY)
        self._file_event_rate   = 0
        self._last_cpu          = 0.0
        self._t0                = time.time()

        self.bridge.log_received.connect(self._on_log)
        self.bridge.score_updated.connect(self._on_score_update)
        self.bridge.file_detected.connect(self._on_file_detected)
        self.bridge.honeyfile_touched.connect(self._on_honeyfile_touched)
        self.bridge.cpu_sample.connect(self._on_cpu_sample)
        self.bridge.file_event.connect(self._on_file_event)
        self.bridge.suspicious_popup.connect(self._show_suspicious_popup)

        self._build_ui()
        self._start_monitors()

        fs_shortcut = QShortcut(QKeySequence("F11"), self)
        fs_shortcut.activated.connect(self._toggle_fullscreen)

        self.poll_timer = QTimer()
        self.poll_timer.timeout.connect(self._poll_engine)
        self.poll_timer.start(1000)

        self.graph_timer = QTimer()
        self.graph_timer.timeout.connect(self._update_graphs)
        self.graph_timer.start(1000)

    def _apply_theme(self):
        self.setStyleSheet(f"""
            QMainWindow, QWidget {{
                background: {COL_BG};
                color: {COL_TEXT};
                font-family: 'Segoe UI', 'Inter', sans-serif;
                font-size: 13px;
            }}
            QScrollBar:vertical {{
                background: {COL_PANEL};
                width: 6px;
                border-radius: 3px;
            }}
            QScrollBar::handle:vertical {{
                background: {COL_BORDER};
                border-radius: 3px;
            }}
        """)

    # ── UI ─────────────────────────────────────────────────
    def _build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        rl = QVBoxLayout(root)
        rl.setContentsMargins(16, 16, 16, 16)
        rl.setSpacing(12)

        rl.addWidget(self._build_header())

        row1 = QHBoxLayout()
        row1.setSpacing(12)
        left = QVBoxLayout()
        left.setSpacing(12)
        left.addWidget(self._build_threat_panel())
        left.addWidget(self._build_honeyfile_panel())
        row1.addLayout(left, stretch=1)
        row1.addWidget(self._build_graphs_panel(), stretch=2)
        rl.addLayout(row1, stretch=2)

        row2 = QHBoxLayout()
        row2.setSpacing(12)
        row2.addWidget(self._build_file_table(), stretch=1)
        row2.addWidget(self._build_log_panel(), stretch=1)
        rl.addLayout(row2, stretch=1)

    # ── Header ─────────────────────────────────────────────
    def _build_header(self) -> QWidget:
        frame = QFrame()
        frame.setStyleSheet(f"""
            QFrame {{
                background: {COL_PANEL};
                border: 1px solid {COL_BORDER};
                border-radius: 10px;
            }}
        """)
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(16, 12, 16, 12)

        title = QLabel("Ransomware Detection System")
        title.setStyleSheet(
            f"color: {COL_ACCENT}; font-size: 18px; font-weight: 700; border: none;"
        )
        layout.addWidget(title)

        sub = QLabel("Phase 2 — Behaviour Monitor")
        sub.setStyleSheet(f"color: {COL_MUTED}; font-size: 12px; border: none;")
        layout.addWidget(sub)
        layout.addStretch()

        self.status_dot = QLabel("● MONITORING")
        self.status_dot.setStyleSheet(
            f"color: {COL_NORMAL}; font-size: 12px; font-weight: 600; border: none;"
        )
        layout.addWidget(self.status_dot)
        layout.addSpacing(16)

        # Fullscreen button
        self.fs_btn = QPushButton("⛶  Fullscreen  (F11)")
        self.fs_btn.setFixedHeight(34)
        self.fs_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.fs_btn.setStyleSheet(f"""
            QPushButton {{
                background: {COL_BTN};
                color: {COL_TEXT};
                border: 1px solid {COL_BORDER};
                border-radius: 6px;
                padding: 0 14px;
                font-size: 12px;
            }}
            QPushButton:hover {{ background: {COL_BTN_HOV}; }}
        """)
        self.fs_btn.clicked.connect(self._toggle_fullscreen)
        layout.addWidget(self.fs_btn)

        layout.addSpacing(8)

        # Simulation button
        self.sim_btn = QPushButton("▶  Run Simulation")
        self.sim_btn.setFixedHeight(34)
        self.sim_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sim_btn.setStyleSheet(f"""
            QPushButton {{
                background: {COL_SIM_BTN};
                color: #1e1e2e;
                border: none;
                border-radius: 6px;
                padding: 0 16px;
                font-weight: 600;
                font-size: 12px;
            }}
            QPushButton:hover {{ background: {COL_SIM_HOV}; }}
            QPushButton:disabled {{
                background: {COL_BTN}; color: {COL_MUTED};
            }}
        """)
        self.sim_btn.clicked.connect(self._run_simulation)
        layout.addWidget(self.sim_btn)

        layout.addSpacing(8)

        # Close application button  ← FIX: now inside the function, before return
        self.close_btn = QPushButton("✕  Close Application")
        self.close_btn.setFixedHeight(34)
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.setStyleSheet(f"""
            QPushButton {{
                background: {COL_BTN};
                color: {COL_TEXT};
                border: 1px solid {COL_BORDER};
                border-radius: 6px;
                padding: 0 14px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background: {COL_RANSOMWARE};
                color: #1e1e2e;
                border: none;
            }}
        """)
        self.close_btn.clicked.connect(self._graceful_close)
        layout.addWidget(self.close_btn)

        return frame   # ← single return, at the very end

    # ── Threat panel ───────────────────────────────────────
    def _build_threat_panel(self) -> CardPanel:
        card = CardPanel("Threat Level")

        self.score_label = QLabel("0")
        self.score_label.setStyleSheet(
            f"color: {COL_NORMAL}; font-size: 52px; font-weight: 700; border: none;"
        )
        self.score_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card.layout.addWidget(self.score_label)

        self.score_bar = QProgressBar()
        self.score_bar.setRange(0, 100)
        self.score_bar.setValue(0)
        self.score_bar.setTextVisible(False)
        self.score_bar.setFixedHeight(8)
        self._set_bar_color(COL_NORMAL)
        card.layout.addWidget(self.score_bar)

        self.level_label = QLabel("NORMAL")
        self.level_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.level_label.setStyleSheet(
            f"color: {COL_NORMAL}; font-size: 15px; font-weight: 700; "
            f"letter-spacing: 2px; border: none;"
        )
        card.layout.addWidget(self.level_label)

        thresholds = QHBoxLayout()
        for label, color in [
            ("Normal ≤30",     COL_NORMAL),
            ("Suspicious ≤70", COL_SUSPICIOUS),
            ("Ransomware 71+", COL_RANSOMWARE),
        ]:
            lbl = QLabel(f"● {label}")
            lbl.setStyleSheet(f"color: {color}; font-size: 11px; border: none;")
            thresholds.addWidget(lbl)
        card.layout.addLayout(thresholds)

        self.legit_btn = QPushButton("✓  Mark as Legitimate")
        self.legit_btn.setFixedHeight(30)
        self.legit_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.legit_btn.setStyleSheet(f"""
            QPushButton {{
                background: {COL_NORMAL};
                color: #1e1e2e;
                border: none;
                border-radius: 6px;
                font-size: 11px;
                font-weight: 600;
            }}
            QPushButton:hover {{ background: #94e2a1; }}
        """)
        self.legit_btn.setVisible(False)
        self.legit_btn.clicked.connect(self._mark_legitimate)
        card.layout.addWidget(self.legit_btn)

        return card

    # ── Honeyfile panel ────────────────────────────────────
    def _build_honeyfile_panel(self) -> CardPanel:
        card = CardPanel("Honeyfile Status")
        self.honey_rows = {}

        for name in [
            "AAA_Important_Financials.docx",
            "AAA_Passwords_Backup.txt",
            "AAA_Employee_Records.xlsx",
            "AAA_Crypto_Wallet_Keys.txt",
            "AAA_System_Credentials.pdf",
        ]:
            row = QHBoxLayout()
            dot = QLabel("●")
            dot.setStyleSheet(
                f"color: {COL_NORMAL}; font-size: 12px; border: none;"
            )
            dot.setFixedWidth(16)

            lbl = QLabel(name)
            lbl.setStyleSheet(
                f"color: {COL_TEXT}; font-size: 11px; border: none;"
            )

            status = QLabel("intact")
            status.setStyleSheet(
                f"color: {COL_MUTED}; font-size: 11px; border: none;"
            )
            status.setAlignment(Qt.AlignmentFlag.AlignRight)

            row.addWidget(dot)
            row.addWidget(lbl)
            row.addStretch()
            row.addWidget(status)
            card.layout.addLayout(row)
            self.honey_rows[name] = (dot, status)

        return card

    # ── Graphs panel ───────────────────────────────────────
    def _build_graphs_panel(self) -> CardPanel:
        card = CardPanel("Live Activity Graphs")

        cpu_label = QLabel(
            "CPU Usage — Process Monitor  (red dashed = 80% threshold)"
        )
        cpu_label.setStyleSheet(
            f"color: {COL_CPU_LINE}; font-size: 11px; font-weight: 600; border: none;"
        )
        card.layout.addWidget(cpu_label)

        self.cpu_plot = pg.PlotWidget()
        self.cpu_plot.setFixedHeight(160)
        self.cpu_plot.setYRange(0, 100)
        self.cpu_plot.setLabel("left", "CPU %", color=COL_MUTED, size="10pt")
        self.cpu_plot.showGrid(x=True, y=True, alpha=0.15)
        self.cpu_plot.getAxis("bottom").setStyle(showValues=False)
        self.cpu_plot.setMouseEnabled(x=False, y=False)
        self.cpu_plot.setMenuEnabled(False)
        self.cpu_plot.addItem(pg.InfiniteLine(
            pos=80, angle=0,
            pen=pg.mkPen(color=COL_RANSOMWARE, width=1,
                         style=Qt.PenStyle.DashLine)
        ))
        self.cpu_curve = self.cpu_plot.plot(
            pen=pg.mkPen(color=COL_CPU_LINE, width=2),
            fillLevel=0,
            brush=pg.mkBrush(COL_CPU_LINE + "22")
        )
        card.layout.addWidget(self.cpu_plot)

        file_label = QLabel(
            "File Event Rate — File Monitor  (red dashed = 10 events/s threshold)"
        )
        file_label.setStyleSheet(
            f"color: {COL_FILE_LINE}; font-size: 11px; font-weight: 600; border: none;"
        )
        card.layout.addWidget(file_label)

        self.file_plot = pg.PlotWidget()
        self.file_plot.setFixedHeight(160)
        self.file_plot.setYRange(0, 20)
        self.file_plot.setLabel("left", "Events/s", color=COL_MUTED, size="10pt")
        self.file_plot.showGrid(x=True, y=True, alpha=0.15)
        self.file_plot.getAxis("bottom").setStyle(showValues=False)
        self.file_plot.setMouseEnabled(x=False, y=False)
        self.file_plot.setMenuEnabled(False)
        self.file_plot.addItem(pg.InfiniteLine(
            pos=10, angle=0,
            pen=pg.mkPen(color=COL_RANSOMWARE, width=1,
                         style=Qt.PenStyle.DashLine)
        ))
        self.file_curve = self.file_plot.plot(
            pen=pg.mkPen(color=COL_FILE_LINE, width=2),
            fillLevel=0,
            brush=pg.mkBrush(COL_FILE_LINE + "22")
        )
        card.layout.addWidget(self.file_plot)

        legend = QHBoxLayout()
        for text, color in [
            ("─── CPU usage",          COL_CPU_LINE),
            ("─── File event rate",    COL_FILE_LINE),
            ("- - - Detection threshold", COL_RANSOMWARE),
        ]:
            lbl = QLabel(text)
            lbl.setStyleSheet(f"color: {color}; font-size: 11px; border: none;")
            legend.addWidget(lbl)
        legend.addStretch()
        card.layout.addLayout(legend)

        return card

    # ── File table ─────────────────────────────────────────
    def _build_file_table(self) -> CardPanel:
        card = CardPanel("Detected Files")
        self.file_table = QTableWidget(0, 3)
        self.file_table.setHorizontalHeaderLabels(["Time", "File", "Signal"])
        self.file_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.file_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch
        )
        self.file_table.setColumnWidth(0, 80)
        self.file_table.verticalHeader().setVisible(False)
        self.file_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.file_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.file_table.setStyleSheet(f"""
            QTableWidget {{
                background: {COL_BG};
                border: none;
                gridline-color: {COL_BORDER};
                color: {COL_TEXT};
                font-size: 12px;
            }}
            QHeaderView::section {{
                background: {COL_BTN};
                color: {COL_MUTED};
                border: none;
                padding: 6px;
                font-size: 11px;
                font-weight: 600;
            }}
            QTableWidget::item:selected {{
                background: {COL_BTN_HOV};
            }}
        """)
        card.layout.addWidget(self.file_table)
        return card

    # ── Log panel ──────────────────────────────────────────
    def _build_log_panel(self) -> CardPanel:
        card = CardPanel("Live Log Feed")
        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setStyleSheet(f"""
            QTextEdit {{
                background: {COL_BG};
                border: none;
                color: {COL_TEXT};
                font-family: 'Consolas', 'Courier New', monospace;
                font-size: 11px;
            }}
        """)
        card.layout.addWidget(self.log_view)
        return card

    # ── Monitor startup ────────────────────────────────────
    def _start_monitors(self):
        import logging as _logging

        bridge = self.bridge

        class BridgeHandler(_logging.Handler):
            def emit(self_, record):
                try:
                    msg   = self_.format(record)
                    level = record.levelname
                    bridge.log_received.emit(level, msg)

                    text = record.getMessage().lower()

                    if "extension change" in text or "entropy spike" in text:
                        ts  = datetime.now().strftime("%H:%M:%S")
                        sig = record.getMessage()
                        fp  = sig.split(":")[-1].strip() if ":" in sig else sig
                        bridge.file_detected.emit(
                            ts, fp, sig.split("|")[-1].strip()
                        )

                    if "honeyfile" in text:
                        bridge.honeyfile_touched.emit(record.getMessage())

                    if "suspicious activity" in text:
                        bridge.suspicious_popup.emit()

                except Exception:
                    pass

        self.logger = setup_logger()
        bh = BridgeHandler()
        bh.setFormatter(_logging.Formatter(
            "%(asctime)s - %(levelname)s - %(message)s",
            datefmt="%H:%M:%S"
        ))
        self.logger.addHandler(bh)

        self.engine    = DetectionEngine(self.logger)
        self.responder = ResponseEngine(self.logger, self.engine)

        try:
            self.file_observer = start_file_monitor(
                path   = MONITOR_PATH,
                logger = self.logger,
                engine = self.engine
            )
        except FileNotFoundError as e:
            self._append_log("ERROR", f"File monitor failed: {e}")
            return

        self._patch_file_monitor()

        try:
            self.honey_observer, self.honey_integrity = start_honeyfile_monitor(
                directory = MONITOR_PATH,
                logger    = self.logger,
                engine    = self.engine
            )
        except FileNotFoundError as e:
            self._append_log("ERROR", f"Honeyfile monitor failed: {e}")
            return

        self.process_thread = start_process_monitor(
            logger   = self.logger,
            engine   = self.engine,
            interval = PROCESS_POLL_INTERVAL
        )

        self._patch_cpu_recording()
        self._monitors_started = True

    def _patch_file_monitor(self):
        bridge   = self.bridge
        orig_mod = self.engine.record_file_modification
        orig_ext = self.engine.record_extension_change

        def patched_mod(*a, **kw):
            try:
                bridge.file_event.emit()
                return orig_mod(*a, **kw)
            except Exception:
                pass

        def patched_ext(*a, **kw):
            try:
                bridge.file_event.emit()
                return orig_ext(*a, **kw)
            except Exception:
                pass

        self.engine.record_file_modification = patched_mod
        self.engine.record_extension_change  = patched_ext

    def _patch_cpu_recording(self):
        bridge = self.bridge

        def cpu_sampler():
            import psutil
            while True:
                try:
                    cpus = [
                        p.cpu_percent(interval=None)
                        for p in psutil.process_iter(["cpu_percent"])
                        if p.info.get("cpu_percent") is not None
                    ]
                    if cpus:
                        bridge.cpu_sample.emit(max(cpus))
                except Exception:
                    pass
                time.sleep(2)

        threading.Thread(target=cpu_sampler, daemon=True).start()

    # ── Graph update ───────────────────────────────────────
    def _update_graphs(self):
        now = time.time() - self._t0
        self._graph_times.append(now)
        self._cpu_values.append(self._last_cpu)
        self._file_event_counts.append(self._file_event_rate)
        self._file_event_rate = 0

        times = list(self._graph_times)
        if len(times) < 2:
            return

        t_min = times[0]
        xs    = [t - t_min for t in times]

        self.cpu_curve.setData(xs, list(self._cpu_values))
        self.file_curve.setData(xs, list(self._file_event_counts))

        max_fe = max(self._file_event_counts) if self._file_event_counts else 0
        if max_fe > 20:
            self.file_plot.setYRange(0, max_fe + 5)
        else:
            self.file_plot.setYRange(0, 20)

    # ── Polling ────────────────────────────────────────────
    def _poll_engine(self):
        if not self._monitors_started:
            return

        score = self.engine.threat_score
        level = self.engine.current_threat_level
        self.bridge.score_updated.emit(score, level)

        if level == "RANSOMWARE":
            now  = time.time()
            pids = self.engine.get_implicated_pids()
            if now - self.last_response_time > RESPONSE_COOLDOWN:
                self.last_response_time = now
                if pids:
                    self.responder.respond(pids)

    # ── Slots ──────────────────────────────────────────────
    def _on_cpu_sample(self, value: float):
        self._last_cpu = value

    def _on_file_event(self):
        self._file_event_rate += 1

    def _on_score_update(self, score: int, level: str):
        color = {
            "NORMAL"    : COL_NORMAL,
            "SUSPICIOUS": COL_SUSPICIOUS,
            "RANSOMWARE": COL_RANSOMWARE,
        }.get(level, COL_NORMAL)

        self.score_label.setText(str(score))
        self.score_label.setStyleSheet(
            f"color: {color}; font-size: 52px; font-weight: 700; border: none;"
        )
        self.score_bar.setValue(min(score, 100))
        self._set_bar_color(color)

        self.level_label.setText(level)
        self.level_label.setStyleSheet(
            f"color: {color}; font-size: 15px; font-weight: 700; "
            f"letter-spacing: 2px; border: none;"
        )
        self.status_dot.setText(f"● {level}")
        self.status_dot.setStyleSheet(
            f"color: {color}; font-size: 12px; font-weight: 600; border: none;"
        )
        self.legit_btn.setVisible(level in ("SUSPICIOUS", "RANSOMWARE"))

    def _set_bar_color(self, color: str):
        self.score_bar.setStyleSheet(f"""
            QProgressBar {{
                background: {COL_BTN};
                border-radius: 4px;
                border: none;
            }}
            QProgressBar::chunk {{
                background: {color};
                border-radius: 4px;
            }}
        """)

    def _on_log(self, level: str, message: str):
        self._append_log(level, message)

    def _append_log(self, level: str, message: str):
        color = {
            "CRITICAL": COL_RANSOMWARE,
            "WARNING" : COL_SUSPICIOUS,
            "ERROR"   : COL_RANSOMWARE,
            "INFO"    : COL_TEXT,
            "DEBUG"   : COL_MUTED,
        }.get(level, COL_TEXT)
        self.log_view.append(
            f'<span style="color:{color}">{message}</span>'
        )
        self.log_view.verticalScrollBar().setValue(
            self.log_view.verticalScrollBar().maximum()
        )

    def _on_file_detected(self, ts: str, filepath: str, signal: str):
        row = self.file_table.rowCount()
        self.file_table.insertRow(row)
        for col, text in enumerate([ts, filepath, signal]):
            item = QTableWidgetItem(text)
            item.setForeground(QColor(COL_TEXT))
            self.file_table.setItem(row, col, item)
        self.file_table.scrollToBottom()

    def _on_honeyfile_touched(self, message: str):
        for name, (dot, status) in self.honey_rows.items():
            if name in message:
                dot.setStyleSheet(
                    f"color: {COL_RANSOMWARE}; font-size: 12px; border: none;"
                )
                status.setText("TOUCHED")
                status.setStyleSheet(
                    f"color: {COL_RANSOMWARE}; font-size: 11px; "
                    f"font-weight: 600; border: none;"
                )

    def _show_suspicious_popup(self):
        if self._popup_showing:
            return
        self._popup_showing = True

        dialog = SuspiciousDialog(self)

        def on_finished(result):
            if result == QDialog.DialogCode.Accepted:
                self.engine.reset()
                self._append_log(
                    "INFO",
                    "User marked activity as legitimate — score reset to 0."
                )
            else:
                self._append_log(
                    "WARNING",
                    "User confirmed suspicious activity — monitoring escalated."
                )
            self._popup_showing = False

        dialog.finished.connect(on_finished)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.show()

    def _mark_legitimate(self):
        self.engine.reset()
        self._append_log(
            "INFO", "Activity marked legitimate — score reset to 0."
        )
        self.legit_btn.setVisible(False)

    # ── Fullscreen ─────────────────────────────────────────
    def _toggle_fullscreen(self):
        if self._is_fullscreen:
            self.showNormal()
            self.fs_btn.setText("⛶  Fullscreen  (F11)")
            self._is_fullscreen = False
        else:
            self.showFullScreen()
            self.fs_btn.setText("⊡  Exit Fullscreen  (F11)")
            self._is_fullscreen = True

    # ── Simulation ─────────────────────────────────────────
    def _run_simulation(self):
        self.sim_btn.setEnabled(False)
        self.sim_btn.setText("⏳  Running...")
        self._append_log("INFO", "--- Simulation started ---")

        def run():
            try:
                result = subprocess.run(
                    [sys.executable, "simulate_attack.py"],
                    capture_output = True,
                    text           = True,
                    timeout        = 60
                )
                if result.returncode != 0:
                    self.bridge.log_received.emit(
                        "ERROR",
                        f"Simulation error: {result.stderr.strip()}"
                    )
            except subprocess.TimeoutExpired:
                self.bridge.log_received.emit(
                    "WARNING", "Simulation timed out after 60s."
                )
            except Exception as e:
                self.bridge.log_received.emit(
                    "ERROR", f"Simulation failed: {e}"
                )
            finally:
                self.sim_btn.setEnabled(True)
                self.sim_btn.setText("▶  Run Simulation")
                self.bridge.log_received.emit(
                    "INFO", "--- Simulation completed ---"
                )

        threading.Thread(target=run, daemon=True).start()

    # ── Graceful close  ← NEW METHOD ──────────────────────
    def _graceful_close(self):
        self._append_log("INFO", "Shutdown initiated by user...")
        self.close()   # triggers closeEvent which stops all monitors cleanly

    # ── Shutdown ───────────────────────────────────────────
    def closeEvent(self, event):
        self.poll_timer.stop()
        self.graph_timer.stop()
        if self._monitors_started:
            try:
                self.file_observer.stop();   self.file_observer.join(timeout=2)
                self.honey_observer.stop();  self.honey_observer.join(timeout=2)
                self.honey_integrity.stop(); self.honey_integrity.join(timeout=2)
                self.process_thread.stop();  self.process_thread.join(timeout=2)
            except Exception:
                pass
        event.accept()


# ── Entry point ────────────────────────────────────────────
def main():
    app = QApplication(sys.argv)
    app.setApplicationName("Ransomware Detection System")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()