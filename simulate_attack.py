# simulate_attack.py
import os
import time
import random
import string

# ── Config ────────────────────────────────────────────────
TARGET_DIR    = "test_folder"
NUM_FILES     = 50
DELAY_SECONDS = 0.05


def make_high_entropy_bytes(size=512):
    """Generate pseudo-random bytes that mimic encrypted content."""
    return bytes(random.getrandbits(8) for _ in range(size))


def simulate_encrypt_file(filepath):
    """Read the file, overwrite with high-entropy data, rename to .enc"""
    with open(filepath, "rb") as f:
        _ = f.read()

    with open(filepath, "wb") as f:
        f.write(make_high_entropy_bytes(512))

    enc_path = filepath + ".enc"
    os.rename(filepath, enc_path)
    return enc_path


def create_target_files(directory, count):
    """Create decoy plaintext files to be encrypted."""
    os.makedirs(directory, exist_ok=True)
    filepaths = []
    for i in range(count):
        ext  = random.choice([".txt", ".docx", ".jpg", ".pdf"])
        path = os.path.join(directory, f"file{i}{ext}")
        with open(path, "w") as f:
            content = "".join(random.choices(string.ascii_letters + " ", k=200))
            f.write(content)
        filepaths.append(path)
    return filepaths


def main():
    print("[*] Ransomware simulation starting...")
    print(f"[*] Target directory : {TARGET_DIR}")
    print(f"[*] Files to encrypt : {NUM_FILES}")
    print(f"[*] Delay per file   : {DELAY_SECONDS}s\n")

    print("[*] Creating target files...")
    files = create_target_files(TARGET_DIR, NUM_FILES)
    time.sleep(0.5)

    print("[*] Beginning encryption simulation...\n")
    for filepath in files:
        try:
            enc_path = simulate_encrypt_file(filepath)
            print(f"  [ENCRYPTED] {os.path.basename(filepath)} "
                  f"→ {os.path.basename(enc_path)}")
        except FileNotFoundError:
            print(f"  [SKIP] {filepath} not found")

        time.sleep(DELAY_SECONDS)

    note_path = os.path.join(TARGET_DIR, "!_READ_ME_NOW_!.txt")
    with open(note_path, "w") as f:
        f.write("YOUR FILES HAVE BEEN ENCRYPTED.\n"
                "Send 0.5 BTC to recover them.\n")
    print(f"\n[*] Ransom note dropped: {note_path}")
    print("\n[✓] Simulation completed.")


if __name__ == "__main__":
    main()