# response_engine.py
import os
import signal
import threading
import time
import psutil
import logging

from detection_engine import DetectionEngine

# ── Configuration ─────────────────────────────────────────
SUSPEND_BEFORE_KILL_SECONDS = 3.0   # time between SIGSTOP and SIGKILL
MAX_KILL_ATTEMPTS           = 3     # retries if process survives SIGKILL
KILL_RETRY_INTERVAL         = 1.0   # seconds between kill retries
PROTECTED_PIDS              = {1}   # PIDs never allowed to be killed (init/systemd)


class ResponseEngine:
    """
    Phase 2 automated ransomware containment.
    Receives implicated PIDs from DetectionEngine and contains them via:
      1. SIGSTOP  — suspend immediately (freeze in place)
      2. SIGKILL  — terminate after confirmation window
      3. Child process sweep — kill any children spawned before suspension
    """

    def __init__(self, logger: logging.Logger, engine: DetectionEngine):
        self.logger = logger
        self.engine = engine
        self._lock  = threading.Lock()

        # Track PIDs already being handled — prevents duplicate response
        self._handled_pids: set = set()

    # ── Public entry point ────────────────────────────────

    def respond(self, pids: set):
        """
        Called by main.py when DetectionEngine crosses the RANSOMWARE threshold.
        Spawns a containment thread per PID so the main loop is never blocked.
        """
        if not pids:
            self.logger.warning("ResponseEngine.respond() called with no PIDs.")
            return

        for pid in pids:
            with self._lock:
                if pid in self._handled_pids:
                    continue
                if pid in PROTECTED_PIDS:
                    self.logger.error(
                        "Containment refused — PID %d is in PROTECTED_PIDS.", pid
                    )
                    continue
                self._handled_pids.add(pid)

            t = threading.Thread(
                target   = self._contain,
                args     = (pid,),
                daemon   = True,
                name     = f"contain-{pid}"
            )
            t.start()

    # ── Containment logic ─────────────────────────────────

    def _contain(self, pid: int):
        """Full containment sequence for a single PID."""
        self.logger.critical("Containment started for PID %d", pid)

        # ── Step 1: Snapshot children before suspending ───
        children = self._get_children(pid)
        if children:
            self.logger.info(
                "PID %d has %d child process(es): %s",
                pid, len(children), [c.pid for c in children]
            )

        # ── Step 2: SIGSTOP — freeze the process instantly ─
        if not self._send_signal(pid, signal.SIGSTOP, "SIGSTOP"):
            return   # process already gone

        self.logger.critical(
            "PID %d suspended (SIGSTOP). Waiting %ss before termination.",
            pid, SUSPEND_BEFORE_KILL_SECONDS
        )

        # Suspend children immediately too
        for child in children:
            self._send_signal(child.pid, signal.SIGSTOP, "SIGSTOP (child)")

        # ── Step 3: Confirmation window ───────────────────
        # In Phase 4 a GUI confirmation can interrupt this sleep.
        # For now it proceeds automatically.
        time.sleep(SUSPEND_BEFORE_KILL_SECONDS)

        # ── Step 4: SIGKILL — terminate ───────────────────
        self._kill_with_retry(pid)

        # Kill children after parent is confirmed dead
        for child in children:
            self._kill_with_retry(child.pid)

        # ── Step 5: Verify containment ────────────────────
        if self._process_exists(pid):
            self.logger.error(
                "PID %d still alive after SIGKILL — manual intervention required.",
                pid
            )
        else:
            self.logger.critical("PID %d successfully terminated.", pid)
            self._post_containment(pid)

    def _kill_with_retry(self, pid: int):
        """Send SIGKILL with retries. Logs outcome per attempt."""
        for attempt in range(1, MAX_KILL_ATTEMPTS + 1):
            if not self._process_exists(pid):
                self.logger.info(
                    "PID %d already gone before kill attempt %d.", pid, attempt
                )
                return

            self._send_signal(pid, signal.SIGKILL, f"SIGKILL attempt {attempt}")

            time.sleep(KILL_RETRY_INTERVAL)

            if not self._process_exists(pid):
                self.logger.critical(
                    "PID %d terminated on kill attempt %d.", pid, attempt
                )
                return

        self.logger.error(
            "PID %d survived %d SIGKILL attempts.", pid, MAX_KILL_ATTEMPTS
        )

    def _post_containment(self, pid: int):
        """
        Actions taken after a PID is confirmed dead:
          - Reset the detection engine so fresh monitoring resumes
          - Log forensic summary
        """
        self.logger.critical(
            "=== CONTAINMENT COMPLETE === PID %d eliminated.", pid
        )
        self.logger.critical(
            "Threat score at time of containment: %d  Level: %s",
            self.engine.threat_score,
            self.engine.current_threat_level
        )

        # Reset engine — clears score and event history for next detection cycle
        self.engine.reset()
        self.logger.info("Detection engine reset. Monitoring resumed.")

    # ── Signal helpers ────────────────────────────────────

    def _send_signal(self, pid: int, sig: signal.Signals, label: str) -> bool:
        """
        Send `sig` to `pid`. Returns True on success, False if process not found.
        """
        try:
            os.kill(pid, sig)
            self.logger.info("Sent %s to PID %d", label, pid)
            return True

        except ProcessLookupError:
            self.logger.info(
                "PID %d not found when sending %s — already exited.", pid, label
            )
            return False

        except PermissionError:
            self.logger.error(
                "Permission denied sending %s to PID %d. "
                "Run as root or add CAP_KILL capability.",
                label, pid
            )
            return False

    def _process_exists(self, pid: int) -> bool:
        """Return True if the PID is still alive."""
        try:
            os.kill(pid, 0)   # signal 0 = existence check, no actual signal
            return True
        except (ProcessLookupError, PermissionError):
            return False

    def _get_children(self, pid: int) -> list:
        """Return list of child psutil.Process objects (empty if none / access denied)."""
        try:
            parent = psutil.Process(pid)
            return parent.children(recursive=True)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return []