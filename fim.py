import hashlib
import json
import os
import sys
from datetime import datetime

BASELINE_FILE = "fim_baseline.json"


def compute_sha256(filepath: str) -> str | None:
    """Computes the SHA-256 hash of a file in chunks to support large files."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        return sha256.hexdigest()
    except OSError:
        return None


def scan_directory(target_dir: str, ignore_files: set[str]) -> dict[str, str]:
    """Recursively hashes all files inside the target directory."""
    hashes: dict[str, str] = {}
    for root, _, files in os.walk(target_dir):
        for filename in files:
            if filename in ignore_files:
                continue
            full_path = os.path.join(root, filename)
            rel_path = os.path.relpath(full_path, target_dir)
            file_hash = compute_sha256(full_path)
            if file_hash:
                hashes[rel_path] = file_hash
    return hashes


def create_baseline(target_dir: str) -> None:
    """Creates and saves a fresh SHA-256 integrity baseline."""
    ignore = {BASELINE_FILE, os.path.basename(__file__)}
    hashes = scan_directory(target_dir, ignore)
    payload = {
        "directory": os.path.abspath(target_dir),
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "files": hashes,
    }
    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=4)

    print(f"[+] Baseline saved to '{BASELINE_FILE}' ({len(hashes)} files indexed).")


def verify_integrity(target_dir: str) -> None:
    """Compares current directory state against the saved baseline."""
    if not os.path.isfile(BASELINE_FILE):
        print(f"[!] Baseline file '{BASELINE_FILE}' not found. Run mode [1] first.")
        sys.exit(1)

    with open(BASELINE_FILE, "r", encoding="utf-8") as f:
        baseline_data = json.load(f)

    old_files: dict[str, str] = baseline_data.get("files", {})
    ignore = {BASELINE_FILE, os.path.basename(__file__)}
    current_files = scan_directory(target_dir, ignore)

    modified = [p for p in current_files if p in old_files and current_files[p] != old_files[p]]
    added = [p for p in current_files if p not in old_files]
    deleted = [p for p in old_files if p not in current_files]

    print("=" * 65)
    print("             FILE INTEGRITY MONITOR (SHA-256)")
    print("=" * 65)
    print(f"Target Directory  : {os.path.abspath(target_dir)}")
    print(f"Baseline Created  : {baseline_data.get('created_at')}")
    print(f"Files Checked     : {len(current_files)}")
    print("-" * 65)

    if not (modified or added or deleted):
        print("[+] INTEGRITY VERIFIED: No unauthorized changes detected.")
    else:
        for path in modified:
            print(f"[!] MODIFIED : {path}")
        for path in added:
            print(f"[+] NEW FILE : {path}")
        for path in deleted:
            print(f"[-] DELETED  : {path}")
    print("=" * 65)


def main() -> None:
    print("[1] Create new SHA-256 baseline")
    print("[2] Verify directory integrity against baseline")
    choice = input("\nSelect an option (1/2): ").strip()

    if choice not in ("1", "2"):
        print("[!] Invalid option.")
        sys.exit(1)

    target_dir = input("Enter directory path to monitor (default '.'): ").strip() or "."
    if not os.path.isdir(target_dir):
        print(f"[!] Directory not found: {target_dir}")
        sys.exit(1)

    if choice == "1":
        create_baseline(target_dir)
    else:
        verify_integrity(target_dir)


if __name__ == "__main__":
    main()