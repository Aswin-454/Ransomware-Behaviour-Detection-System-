# entropy_checker.py
import math
import os
import logging

ENTROPY_ENCRYPTED_THRESHOLD  = 7.99
ENTROPY_SUSPICIOUS_THRESHOLD = 7.5
READ_SAMPLE_SIZE             = 8192

HIGH_ENTROPY_WHITELIST = {
    ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4",
    ".avi", ".mkv", ".pdf"
}


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1

    length  = len(data)
    entropy = 0.0

    for count in byte_counts:
        if count == 0:
            continue
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 4)


def check_file_entropy(filepath: str, logger: logging.Logger = None) -> dict:
    ext = os.path.splitext(filepath)[1].lower()

    try:
        with open(filepath, "rb") as f:
            data = f.read(READ_SAMPLE_SIZE)

    except PermissionError:
        if logger:
            logger.warning(
                "Entropy check skipped (permission denied): %s", filepath
            )
        return None

    except FileNotFoundError:
        if logger:
            logger.debug(
                "Entropy check skipped (file not found): %s", filepath
            )
        return None

    except OSError as e:
        if logger:
            logger.error("Entropy check failed for %s: %s", filepath, e)
        return None

    entropy = calculate_entropy(data)

    if entropy >= ENTROPY_ENCRYPTED_THRESHOLD:
        if ext in HIGH_ENTROPY_WHITELIST:
            status, flagged = "clean", False
        else:
            status, flagged = "encrypted", True

    elif entropy >= ENTROPY_SUSPICIOUS_THRESHOLD:
        status  = "suspicious"
        flagged = ext not in HIGH_ENTROPY_WHITELIST

    else:
        status, flagged = "clean", False

    result = {
        "filepath" : filepath,
        "entropy"  : entropy,
        "status"   : status,
        "flagged"  : flagged
    }

    if logger and flagged:
        logger.warning(
            "High entropy detected [%.4f] (%s): %s",
            entropy, status, filepath
        )

    return result