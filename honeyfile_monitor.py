# honeyfile_monitor.py
import os
import time
import threading
import hashlib
import logging

from watchdog.observers import Observer
from watchdog.events    import FileSystemEventHandler

from detection_engine   import DetectionEngine

# ── Honeyfile configuration ───────────────────────────────
HONEYFILE_NAMES = [
    "AAA_Important_Financials.docx",
    "AAA_Passwords_Backup.txt",
    "AAA_Employee_Records.xlsx",
    "AAA_Crypto_Wallet_Keys.txt",
    "AAA_System_Credentials.pdf",
]

# Prefix AAA_ sorts honeyfiles to the top of any directory listing,
# maximising the chance ransomware encounters them first.

HONEYFILE_CONTENT = (
    b"CONFIDENTIAL - DO NOT DISTRIBUTE\n"
    b"This file is protected and monitored.\n"
    b"Any modification will trigger an alert.\n"
)


class HoneyfileEventHandler(FileSystemEventHandler):
    """
    Watchdog handler that watches ONLY honeyfiles.
    Any access, modification, move, or deletion fires
    an immediate +100 critical signal into the engine.
    """

    def __init__(
        self,
        logger:         logging.Logger,
        engine:         DetectionEngine,
        honeyfile_paths: set,
        checksums:       dict
    ):
        super().__init__()
        self.logger          = logger
        self.engine          = engine
        self.honeyfile_paths = honeyfile_paths   # set of absolute paths
        self.checksums       = checksums         # path → md5 at creation time

        # Cooldown prevents double-firing on a single touch
        self._alerted:  set   = set()
        self._lock:     threading.Lock = threading.Lock()

    def _is_honeyfile(self, path: str) -> bool:
        return os.path.abspath(path) in self.honeyfile_paths

    def _fire_alert(self, path: str, event_type: str):
        abs_path = os.path.abspath(path)
        with self._lock:
            if abs_path in self._alerted:
                return                       # already fired for this file
            self._alerted.add(abs_path)

        self.logger.critical(
            "HONEYFILE %s: %s", event_type.upper(), abs_path
        )
        self.engine.record_honeyfile_access(
            filepath = abs_path,
            pid      = None    # PID correlation added in Phase 3
        )

    # ── Watchdog event handlers ───────────────────────────

    def on_modified(self, event):
        if event.is_directory or not self._is_honeyfile(event.src_path):
            return
        # Verify the content actually changed (avoids OS metadata-only events)
        if self._content_changed(event.src_path):
            self._fire_alert(event.src_path, "modified")

    def on_moved(self, event):
        if event.is_directory or not self._is_honeyfile(event.src_path):
            return
        self._fire_alert(event.src_path, "renamed")

    def on_deleted(self, event):
        if event.is_directory or not self._is_honeyfile(event.src_path):
            return
        self._fire_alert(event.src_path, "deleted")

    def _content_changed(self, filepath: str) -> bool:
        """Return True if file MD5 differs from the original checksum."""
        try:
            with open(filepath, "rb") as f:
                current = hashlib.md5(f.read()).hexdigest()
            return current != self.checksums.get(os.path.abspath(filepath))
        except OSError:
            return True   # if unreadable, assume tampered


# ── Integrity checker thread ──────────────────────────────

class HoneyfileIntegrityThread(threading.Thread):
    """
    Polls honeyfiles every `interval` seconds to detect access methods
    that bypass inotify (e.g. direct syscalls, NFS, some sandboxes).
    Secondary defence — watchdog is the primary.
    """

    def __init__(
        self,
        logger:          logging.Logger,
        engine:          DetectionEngine,
        honeyfile_paths: set,
        checksums:       dict,
        interval:        float = 5.0
    ):
        super().__init__(daemon=True)
        self.logger          = logger
        self.engine          = engine
        self.honeyfile_paths = honeyfile_paths
        self.checksums       = checksums
        self.interval        = interval
        self._stop_event     = threading.Event()

    def run(self):
        self.logger.info("Honeyfile integrity thread started.")
        while not self._stop_event.is_set():
            for abs_path in self.honeyfile_paths:
                # Check 1 — file deleted
                if not os.path.exists(abs_path):
                    self.logger.critical(
                        "HONEYFILE MISSING (deleted/moved): %s", abs_path
                    )
                    self.engine.record_honeyfile_access(
                        filepath = abs_path,
                        pid      = None
                    )
                    continue

                # Check 2 — content tampered
                try:
                    with open(abs_path, "rb") as f:
                        current = hashlib.md5(f.read()).hexdigest()
                    if current != self.checksums.get(abs_path):
                        self.logger.critical(
                            "HONEYFILE TAMPERED (integrity fail): %s", abs_path
                        )
                        self.engine.record_honeyfile_access(
                            filepath = abs_path,
                            pid      = None
                        )
                except OSError as e:
                    self.logger.warning(
                        "Honeyfile integrity check failed for %s: %s", abs_path, e
                    )

            self._stop_event.wait(self.interval)

    def stop(self):
        self._stop_event.set()


# ── Public factory ────────────────────────────────────────

def deploy_honeyfiles(directory: str, logger: logging.Logger) -> dict:
    """
    Create honeyfiles in `directory` and return a dict of
    {absolute_path: md5_checksum} for integrity verification.
    """
    os.makedirs(directory, exist_ok=True)
    checksums = {}

    for name in HONEYFILE_NAMES:
        path = os.path.abspath(os.path.join(directory, name))

        # Write only if it doesn't already exist (avoid overwriting on restart)
        if not os.path.exists(path):
            with open(path, "wb") as f:
                f.write(HONEYFILE_CONTENT)
            logger.info("Honeyfile deployed: %s", path)
        else:
            logger.info("Honeyfile already present: %s", path)

        with open(path, "rb") as f:
            checksums[path] = hashlib.md5(f.read()).hexdigest()

    return checksums


def start_honeyfile_monitor(
    directory: str,
    logger:    logging.Logger,
    engine:    DetectionEngine,
    interval:  float = 5.0
) -> tuple:
    """
    Deploy honeyfiles, start the watchdog observer and the integrity
    polling thread.

    Returns (observer, integrity_thread) so main.py can stop both
    cleanly on shutdown.
    """
    if not os.path.isdir(directory):
        raise FileNotFoundError(
            f"Honeyfile directory does not exist: {directory}"
        )

    # Deploy decoys and record their checksums
    checksums       = deploy_honeyfiles(directory, logger)
    honeyfile_paths = set(checksums.keys())

    # Watchdog observer (primary detection — inotify-based)
    handler  = HoneyfileEventHandler(logger, engine, honeyfile_paths, checksums)
    observer = Observer()
    observer.schedule(handler, directory, recursive=False)
    observer.start()
    logger.info(
        "Honeyfile watchdog active → %d decoys in %s",
        len(honeyfile_paths),
        os.path.abspath(directory)
    )

    # Integrity polling thread (secondary detection — catches inotify bypass)
    integrity_thread = HoneyfileIntegrityThread(
        logger, engine, honeyfile_paths, checksums, interval
    )
    integrity_thread.start()

    return observer, integrity_thread