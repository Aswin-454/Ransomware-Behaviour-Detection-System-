# process_monitor.py
import threading
import time
import psutil
import logging

from detection_engine import DetectionEngine

# ── Configuration ─────────────────────────────────────────
SUSPICIOUS_DIRS = {"/tmp", "/dev/shm", "/var/tmp"}
CPU_THRESHOLD   = 80     # percent


class ProcessMonitorThread(threading.Thread):
    """
    Background thread that polls running processes and feeds
    signals into DetectionEngine.
    Detects: high CPU usage, processes running from suspicious directories.
    """

    def __init__(
        self,
        logger:   logging.Logger,
        engine:   DetectionEngine,
        interval: float = 2.0
    ):
        super().__init__(daemon=True, name="process-monitor")
        self.logger   = logger
        self.engine   = engine
        self.interval = interval
        self._stop    = threading.Event()

    def run(self):
        self.logger.info("Process monitor started.")

        while not self._stop.is_set():
            try:
                for proc in psutil.process_iter(["pid", "name", "exe", "cpu_percent"]):
                    try:
                        pid  = proc.info["pid"]
                        name = proc.info["name"] or "unknown"
                        cpu  = proc.info["cpu_percent"] or 0.0
                        exe  = proc.info["exe"] or ""

                        # Signal 1 — high CPU
                        if cpu > CPU_THRESHOLD:
                            self.logger.warning(
                                "High CPU [%.1f%%] — PID %d (%s)", cpu, pid, name
                            )
                            self.engine.record_cpu_alert(pid=pid)

                        # Signal 2 — suspicious execution directory
                        if any(exe.startswith(d) for d in SUSPICIOUS_DIRS):
                            self.logger.warning(
                                "Suspicious process path — PID %d (%s): %s",
                                pid, name, exe
                            )
                            self.engine.record_cpu_alert(pid=pid)

                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

            except Exception as e:
                self.logger.error("Process monitor error: %s", e)

            self._stop.wait(self.interval)

        self.logger.info("Process monitor stopped.")

    def stop(self):
        self._stop.set()


def start_process_monitor(
    logger:   logging.Logger,
    engine:   DetectionEngine,
    interval: float = 2.0
) -> ProcessMonitorThread:
    """Start and return the process monitor thread."""
    t = ProcessMonitorThread(logger, engine, interval)
    t.start()
    return t