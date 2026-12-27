import getpass
import math
import re
import secrets
import string
import sys

COMMON_PATTERNS = [
    "123456", "password", "qwerty", "admin", "welcome",
    "letmein", "iloveyou", "monkey", "dragon", "111111", "abc123"
]


def calculate_charset_size(password: str) -> tuple[int, list[str]]:
    """Calculates the character pool size and detects active character sets."""
    pool_size = 0
    sets_used = []

    if re.search(r"[a-z]", password):
        pool_size += 26
        sets_used.append("Lowercase (26)")
    if re.search(r"[A-Z]", password):
        pool_size += 26
        sets_used.append("Uppercase (26)")
    if re.search(r"[0-9]", password):
        pool_size += 10
        sets_used.append("Digits (10)")
    if re.search(r"[^a-zA-Z0-9]", password):
        pool_size += 32
        sets_used.append("Symbols (32)")

    return pool_size, sets_used


def calculate_entropy(password: str, pool_size: int) -> float:
    """Calculates password entropy in bits: E = L * log2(R)."""
    if not password or pool_size == 0:
        return 0.0
    return len(password) * math.log2(pool_size)


def estimate_crack_time(entropy_bits: float, guesses_per_second: float = 1e11) -> str:
    """Estimates offline brute-force crack time assuming 100 billion guesses/sec (GPU rig)."""
    if entropy_bits <= 0:
        return "Instant"

    combinations = 2 ** entropy_bits
    seconds = (combinations / 2) / guesses_per_second

    if seconds < 1:
        return "Instant (< 1 second)"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 31536000:
        return f"{seconds / 86400:.1f} days"
    years = seconds / 31536000
    if years < 1_000_000:
        return f"{years:,.1f} years"
    return "Millions of years (Practically uncrackable)"


def detect_weaknesses(password: str) -> list[str]:
    """Checks for common dictionary patterns, repeats, and length issues."""
    warnings = []
    lower_pw = password.lower()

    if len(password) < 12:
        warnings.append("Length is under 12 characters (vulnerable to modern GPU cracking).")

    for pattern in COMMON_PATTERNS:
        if pattern in lower_pw:
            warnings.append(f"Contains predictable pattern: '{pattern}'")

    if re.search(r"(.)\1{2,}", password):
        warnings.append("Contains 3 or more repeated consecutive characters (e.g., 'aaa', '111').")

    if re.search(r"(19\d\d|20[0-2]\d)", password):
        warnings.append("Contains a year-like number (e.g., 1990-2029), commonly targeted in wordlists.")

    return warnings


def generate_secure_password(length: int = 16) -> str:
    """Generates a cryptographically secure random password using the secrets module."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in candidate)
            and any(c.isupper() for c in candidate)
            and any(c.isdigit() for c in candidate)
            and any(c in "!@#$%^&*()-_=+" for c in candidate)
        ):
            return candidate


def classify_strength(entropy: float, has_warnings: bool) -> str:
    if entropy < 40 or (has_warnings and entropy < 60):
        return "WEAK"
    if entropy < 65:
        return "MODERATE"
    if entropy < 85:
        return "STRONG"
    return "VERY STRONG"


def main() -> None:
    print("=" * 60)
    print("      PASSWORD SECURITY & ENTROPY ANALYZER")
    print("=" * 60)
    print("[1] Analyze an existing password")
    print("[2] Generate a cryptographically secure password")
    choice = input("\nSelect an option (1/2): ").strip()

    if choice == "2":
        raw_len = input("Desired length (default 16, min 12): ").strip()
        length = int(raw_len) if raw_len.isdigit() and int(raw_len) >= 12 else 16
        generated = generate_secure_password(length)
        pool, _ = calculate_charset_size(generated)
        entropy = calculate_entropy(generated, pool)
        print("-" * 60)
        print(f"Generated Password : {generated}")
        print(f"Entropy            : {entropy:.2f} bits")
        print(f"Est. Crack Time    : {estimate_crack_time(entropy)}")
        print("-" * 60)
        return

    if choice != "1":
        print("[!] Invalid option.")
        sys.exit(1)

    # getpass hides keystrokes on screen for OPSEC (prevents shoulder surfing)
    password = getpass.getpass("Enter password to analyze (input hidden): ")
    if not password:
        print("[!] Password cannot be empty.")
        sys.exit(1)

    pool_size, sets_used = calculate_charset_size(password)
    entropy = calculate_entropy(password, pool_size)
    warnings = detect_weaknesses(password)
    rating = classify_strength(entropy, bool(warnings))
    crack_time = estimate_crack_time(entropy)

    print("-" * 60)
    print(f"Length          : {len(password)} characters")
    print(f"Character Sets  : {', '.join(sets_used) if sets_used else 'None'}")
    print(f"Pool Size (R)   : {pool_size}")
    print(f"Entropy (Bits)  : {entropy:.2f} bits")
    print(f"Est. Crack Time : {crack_time}")
    print(f"Overall Rating  : {rating}")
    print("-" * 60)

    if warnings:
        print("[!] Security Warnings:")
        for w in warnings:
            print(f"    - {w}")
    else:
        print("[+] No obvious structural weaknesses detected.")


if __name__ == "__main__":
    main()