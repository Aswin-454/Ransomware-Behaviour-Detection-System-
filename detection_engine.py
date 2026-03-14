# detection_engine.py
import time
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Optional
import logging

SCORE_RAPID_FILE_MODIFICATIONS = 20
SCORE_EXTENSION_CHANGE         = 30
SCORE_HIGH_CPU                 = 10
SCORE_ENTROPY_SPIKE            = 40
SCORE_HONEYFILE_TOUCHED        = 100

LEVEL_NORMAL     = 30
LEVEL_SUSPICIOUS = 70
SCORE_MAX        = 100   # ← hard cap, score never exceeds this

FILE_EVENT_WINDOW_SECONDS = 10

SCORE_DECAY_INTERVAL  = 15.0
SCORE_DECAY_AMOUNT    = 10
SCORE_DECAY_FLOOR     = 0


@dataclass
class ThreatEvent:
    signal:    str
    score:     int
    pid:       Optional[int]
    filepath:  Optional[str]
    entropy:   Optional[float]
    timestamp: float = field(default_factory=time.time)


class DetectionEngine:

    def __init__(self, logger: logging.Logger):
        self.logger = logger
        self._lock  = threading.Lock()

        self._file_event_times: deque = deque()
        self._threat_events:    list  = []
        self.threat_score:      int   = 0
        self._rapid_mod_scored: bool  = False
        self._ransomware_alerted: bool = False
        self._suspicious_alerted: bool = False

        # Per-type contribution caps — prevents one signal type
        # from dominating the entire score
        self._type_scores: dict = {}

        self._decay_thread = threading.Thread(
            target=self._decay_loop, daemon=True, name="score-decay"
        )
        self._decay_thread.start()

    def _decay_loop(self):
        while True:
            time.sleep(SCORE_DECAY_INTERVAL)
            with self._lock:
                if self.threat_score <= 0:
                    continue
                if self.threat_score > LEVEL_SUSPICIOUS:
                    continue

                old_score = self.threat_score
                self.threat_score = max(
                    SCORE_DECAY_FLOOR,
                    self.threat_score - SCORE_DECAY_AMOUNT
                )

                decayed   = old_score - self.threat_score
                remaining = decayed
                while self._threat_events and remaining > 0:
                    oldest = self._threat_events[0]
                    if oldest.score <= remaining:
                        remaining -= oldest.score
                        self._threat_events.pop(0)
                    else:
                        oldest.score -= remaining
                        remaining = 0

                if self.threat_score <= LEVEL_NORMAL:
                    self._suspicious_alerted = False
                    self._ransomware_alerted = False
                    self._type_scores.clear()

            self.logger.info(
                "Score decay applied: %d → %d", old_score, self.threat_score
            )

    def record_file_modification(self, filepath: str = None, pid: int = None):
        now = time.time()
        with self._lock:
            self._file_event_times.append(now)
            while self._file_event_times and \
                  now - self._file_event_times[0] > FILE_EVENT_WINDOW_SECONDS:
                self._file_event_times.popleft()

            if len(self._file_event_times) > 10 and not self._rapid_mod_scored:
                self._rapid_mod_scored = True
                self._add_event_locked(ThreatEvent(
                    signal="Rapid file modifications",
                    score=SCORE_RAPID_FILE_MODIFICATIONS,
                    pid=pid, filepath=filepath, entropy=None
                ))
            if len(self._file_event_times) <= 10:
                self._rapid_mod_scored = False

    def record_extension_change(self, filepath: str, pid: int = None):
        with self._lock:
            # Cap: extension changes contribute at most +30 total per cycle
            key = "extension_change"
            if self._type_scores.get(key, 0) >= 30:
                return
            self._type_scores[key] = self._type_scores.get(key, 0) + SCORE_EXTENSION_CHANGE
            self._add_event_locked(ThreatEvent(
                signal=f"Suspicious extension change: {filepath}",
                score=SCORE_EXTENSION_CHANGE,
                pid=pid, filepath=filepath, entropy=None
            ))

    def record_cpu_alert(self, pid: int = None):
        with self._lock:
            # Cap: CPU alerts contribute at most +10 total per cycle
            key = "cpu"
            if self._type_scores.get(key, 0) >= 10:
                return
            self._type_scores[key] = self._type_scores.get(key, 0) + SCORE_HIGH_CPU
            self._add_event_locked(ThreatEvent(
                signal="High CPU usage detected",
                score=SCORE_HIGH_CPU,
                pid=pid, filepath=None, entropy=None
            ))

    def record_entropy_spike(self, filepath: str, entropy: float, pid: int = None):
        with self._lock:
            key = "entropy"
            if self._type_scores.get(key, 0) >= 40:
                return
            self._type_scores[key] = self._type_scores.get(key, 0) + SCORE_ENTROPY_SPIKE
            self._add_event_locked(ThreatEvent(
                signal=f"Entropy spike [{entropy:.4f}]: {filepath}",
                score=SCORE_ENTROPY_SPIKE,
                pid=pid, filepath=filepath, entropy=entropy
            ))

    def record_honeyfile_access(self, filepath: str, pid: int = None):
        with self._lock:
            self._add_event_locked(ThreatEvent(
                signal=f"Honeyfile accessed: {filepath}",
                score=SCORE_HONEYFILE_TOUCHED,
                pid=pid, filepath=filepath, entropy=None
            ))

    def _add_event_locked(self, event: ThreatEvent):
        # Hard cap at SCORE_MAX
        headroom = SCORE_MAX - self.threat_score
        if headroom <= 0:
            return
        event.score = min(event.score, headroom)

        self.threat_score += event.score
        self._threat_events.append(event)

        self.logger.info(
            "Signal recorded | +%d pts → total %d | %s",
            event.score, self.threat_score, event.signal
        )
        self._analyze_locked()

    def _analyze_locked(self):
        score = self.threat_score

        if score <= LEVEL_NORMAL:
            self._suspicious_alerted = False
            self._ransomware_alerted = False
            return

        if score <= LEVEL_SUSPICIOUS:
            if not self._suspicious_alerted:
                self._suspicious_alerted = True
                self.logger.warning(
                    "⚠  SUSPICIOUS ACTIVITY | Score: %d | Signals: %d",
                    score, len(self._threat_events)
                )
            return

        if not self._ransomware_alerted:
            self._ransomware_alerted = True
            pids    = {e.pid for e in self._threat_events if e.pid is not None}
            pid_str = ", ".join(str(p) for p in pids) if pids else "unknown"
            self.logger.critical(
                "🚨 RANSOMWARE DETECTED | Score: %d | PIDs: %s | Signals: %d",
                score, pid_str, len(self._threat_events)
            )
            for event in self._threat_events:
                self.logger.critical(
                    "  [+%d] %s (pid=%s)",
                    event.score, event.signal, event.pid or "?"
                )

    def analyze(self):
        with self._lock:
            self._analyze_locked()

    def get_implicated_pids(self) -> set:
        with self._lock:
            return {e.pid for e in self._threat_events if e.pid is not None}

    def reset(self):
        with self._lock:
            self.threat_score        = 0
            self._threat_events.clear()
            self._file_event_times.clear()
            self._rapid_mod_scored   = False
            self._ransomware_alerted = False
            self._suspicious_alerted = False
            self._type_scores.clear()
        self.logger.info("Detection engine reset after containment.")

    @property
    def current_threat_level(self) -> str:
        with self._lock:
            if self.threat_score <= LEVEL_NORMAL:
                return "NORMAL"
            if self.threat_score <= LEVEL_SUSPICIOUS:
                return "SUSPICIOUS"
            return "RANSOMWARE"