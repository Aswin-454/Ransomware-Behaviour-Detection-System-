# main.py
import time
import sys
import logging

from logger_setup       import setup_logger
from detection_engine   import DetectionEngine
from file_monitor       import start_file_monitor
from process_monitor    import start_process_monitor
from honeyfile_monitor  import start_honeyfile_monitor
from response_engine    import ResponseEngine

# ── Configuration ──────────────────────────────────────────
MONITOR_PATH          = "test_folder"
PROCESS_POLL_INTERVAL = 2     # seconds between process scans
MAIN_LOOP_INTERVAL    = 1     # seconds between main loop ticks
RESPONSE_COOLDOWN     = 10    # seconds between repeated response calls
                               # (prevents hammering response_engine while
                               #  a containment thread is still running)


def main():

    # ── 1. Logger ──────────────────────────────────────────
    logger = setup_logger()
    logger.info("=" * 60)
    logger.info("Ransomware Detection System  —  Phase 2")
    logger.info("Monitoring : %s", MONITOR_PATH)
    logger.info("=" * 60)

    # ── 2. Detection engine ────────────────────────────────
    engine = DetectionEngine(logger)

    # ── 3. Response engine ─────────────────────────────────
    responder = ResponseEngine(logger, engine)

    # ── 4. File monitor ────────────────────────────────────
    try:
        file_observer = start_file_monitor(
            path      = MONITOR_PATH,
            logger    = logger,
            engine    = engine
        )
    except FileNotFoundError as e:
        logger.critical("Startup failed — file monitor: %s", e)
        sys.exit(1)

    # ── 5. Honeyfile monitor ───────────────────────────────
    try:
        honey_observer, honey_integrity = start_honeyfile_monitor(
            directory = MONITOR_PATH,
            logger    = logger,
            engine    = engine
        )
    except FileNotFoundError as e:
        logger.critical("Startup failed — honeyfile monitor: %s", e)
        file_observer.stop()
        file_observer.join()
        sys.exit(1)

    # ── 6. Process monitor ─────────────────────────────────
    process_thread = start_process_monitor(
        logger   = logger,
        engine   = engine,
        interval = PROCESS_POLL_INTERVAL
    )

    # ── 7. Startup confirmation ────────────────────────────
    logger.info("All monitors active.")
    logger.info("  File monitor      → watching %s", MONITOR_PATH)
    logger.info("  Honeyfile monitor → decoys deployed in %s", MONITOR_PATH)
    logger.info("  Process monitor   → polling every %ds", PROCESS_POLL_INTERVAL)
    logger.info("  Response engine   → containment ready")
    logger.info("Press Ctrl+C to stop.\n")

    # ── 8. Main loop ───────────────────────────────────────
    last_response_time = 0.0

    try:
        while True:
            level = engine.current_threat_level

            if level == "RANSOMWARE":
                now  = time.time()
                pids = engine.get_implicated_pids()

                if now - last_response_time > RESPONSE_COOLDOWN:
                    last_response_time = now

                    if pids:
                        logger.critical(
                            "Dispatching response for PIDs: %s", pids
                        )
                        responder.respond(pids)
                    else:
                        logger.warning(
                            "🚨 RANSOMWARE DETECTED — containment skipped "
                            "(PID unknown, Phase 3 required for auto-kill)"
                        )

            time.sleep(MAIN_LOOP_INTERVAL)

    except KeyboardInterrupt:
        logger.info("Shutdown requested by user (Ctrl+C).")

    # ── 9. Clean shutdown ──────────────────────────────────
    finally:
        logger.info("Stopping file monitor...")
        file_observer.stop()
        file_observer.join()

        logger.info("Stopping honeyfile monitor...")
        honey_observer.stop()
        honey_observer.join()
        honey_integrity.stop()
        honey_integrity.join()

        logger.info("Stopping process monitor...")
        process_thread.stop()
        process_thread.join()

        logger.info("Final threat level  : %s", engine.current_threat_level)
        logger.info("Final threat score  : %d", engine.threat_score)
        logger.info("Ransomware Detection System stopped.")
        logger.info("=" * 60)


if __name__ == "__main__":
    main()