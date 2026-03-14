# file_monitor.py
import time
import os
from collections import deque

from watchdog.observers import Observer
from watchdog.events    import FileSystemEventHandler

from entropy_checker    import check_file_entropy
from detection_engine   import DetectionEngine

# ── Suspicious extensions added by ransomware ─────────────
RANSOMWARE_EXTENSIONS = {
    ".enc", ".locked", ".crypto", ".crypt", ".crypted",
    ".encrypted", ".ransom", ".ryk", ".maze", ".pays"
}

VELOCITY_ALERT_COOLDOWN = 5   # seconds between repeat velocity alerts


class FileActivityHandler(FileSystemEventHandler):

    def __init__(
        self,
        logger,
        engine:    DetectionEngine,
        threshold: int   = 10,
        window:    float = 10.0
    ):
        super().__init__()
        self.logger    = logger
        self.engine    = engine
        self.threshold = threshold
        self.window    = window

        self._event_times:         deque = deque()
        self._last_velocity_alert: float = 0.0

    # ── Velocity detection ────────────────────────────────

    def _record_and_check_velocity(self, filepath: str):
        now = time.time()
        self._event_times.append(now)

        while self._event_times and \
              self._event_times[0] < now - self.window:
            self._event_times.popleft()

        if len(self._event_times) >= self.threshold:
            if now - self._last_velocity_alert > VELOCITY_ALERT_COOLDOWN:
                self._last_velocity_alert = now
                self.engine.record_file_modification(
                    filepath = filepath,
                    pid      = None
                )

    # ── Entropy check ─────────────────────────────────────

    def _check_entropy(self, filepath: str):
        if not os.path.isfile(filepath):
            return
        result = check_file_entropy(filepath, self.logger)
        if result and result["flagged"]:
            self.engine.record_entropy_spike(
                filepath = result["filepath"],
                entropy  = result["entropy"],
                pid      = None
            )

    # ── Watchdog event handlers ───────────────────────────

    def on_created(self, event):
        if event.is_directory:
            return
        self._record_and_check_velocity(event.src_path)

    def on_modified(self, event):
        if event.is_directory:
            return
        self._record_and_check_velocity(event.src_path)
        self._check_entropy(event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        dest_ext = os.path.splitext(event.dest_path)[1].lower()
        if dest_ext in RANSOMWARE_EXTENSIONS:
            self.engine.record_extension_change(
                filepath = event.dest_path,
                pid      = None
            )
            self._check_entropy(event.dest_path)

    def on_deleted(self, event):
        if event.is_directory:
            return
        self._record_and_check_velocity(event.src_path)


# ── Monitor factory ───────────────────────────────────────

def start_file_monitor(
    path:      str,
    logger,
    engine:    DetectionEngine,
    threshold: int   = 10,
    window:    float = 10.0
) -> Observer:

    if not os.path.isdir(path):
        raise FileNotFoundError(
            f"Monitored directory does not exist: {path}"
        )

    handler  = FileActivityHandler(logger, engine, threshold, window)
    observer = Observer()
    observer.schedule(handler, path, recursive=True)
    observer.start()

    logger.info(
        "File monitor started → watching: %s", os.path.abspath(path)
    )
    return observer