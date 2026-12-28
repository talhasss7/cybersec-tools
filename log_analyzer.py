from collections import Counter
import os
import re
import sys

FAILED_LOGIN_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def generate_sample_log(filepath: str = "sample_auth.log") -> None:
    """Generates a realistic sample SSH auth log file for testing."""
    sample_entries = [
        "Dec 28 10:14:02 server sshd[1021]: Failed password for root from 185.220.101.45 port 54122 ssh2",
        "Dec 28 10:14:05 server sshd[1021]: Failed password for root from 185.220.101.45 port 54124 ssh2",
        "Dec 28 10:14:08 server sshd[1021]: Failed password for admin from 185.220.101.45 port 54129 ssh2",
        "Dec 28 10:14:11 server sshd[1021]: Failed password for invalid user deploy from 185.220.101.45 port 54135 ssh2",
        "Dec 28 10:14:15 server sshd[1021]: Failed password for root from 185.220.101.45 port 54140 ssh2",
        "Dec 28 11:02:19 server sshd[1140]: Accepted publickey for analyst from 10.0.2.15 port 49812 ssh2",
        "Dec 28 12:30:44 server sshd[1290]: Failed password for invalid user test from 45.33.32.156 port 39201 ssh2",
        "Dec 28 12:30:49 server sshd[1290]: Failed password for invalid user oracle from 45.33.32.156 port 39205 ssh2",
        "Dec 28 14:18:10 server sshd[1405]: Failed password for root from 192.168.1.99 port 60112 ssh2",
    ]
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(sample_entries) + "\n")
    print(f"[+] Sample log generated: {filepath}")


def analyze_log(filepath: str, threshold: int = 3) -> None:
    """Parses authentication logs and flags IPs exceeding the failed-login threshold."""
    if not os.path.isfile(filepath):
        print(f"[!] File not found: {filepath}")
        sys.exit(1)

    ip_counter: Counter[str] = Counter()
    user_counter: Counter[str] = Counter()
    total_lines = 0

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_lines += 1
            match = FAILED_LOGIN_PATTERN.search(line)
            if match:
                ip_counter[match.group("ip")] += 1
                user_counter[match.group("user")] += 1

    total_failed = sum(ip_counter.values())
    flagged_ips = {ip: count for ip, count in ip_counter.items() if count >= threshold}

    print("=" * 65)
    print("           SOC AUTHENTICATION LOG ANALYZER")
    print("=" * 65)
    print(f"Log File Analyzed    : {filepath}")
    print(f"Total Lines Scanned  : {total_lines}")
    print(f"Total Failed Logins  : {total_failed}")
    print(f"Alert Threshold      : >= {threshold} failed attempts")
    print("-" * 65)

    if flagged_ips:
        print("[!] Flagged Brute-Force Suspects:")
        for ip, count in sorted(flagged_ips.items(), key=lambda x: x[1], reverse=True):
            print(f"    - {ip:<18} | {count} failed attempts")
    else:
        print("[+] No IP addresses exceeded the brute-force threshold.")

    if user_counter:
        print("-" * 65)
        print("[*] Most Targeted Usernames:")
        for user, count in user_counter.most_common(5):
            print(f"    - {user:<18} | {count} attempt(s)")
    print("=" * 65)


def main() -> None:
    print("[1] Analyze an existing log file")
    print("[2] Generate sample log & run demo analysis")
    choice = input("\nSelect an option (1/2): ").strip()

    if choice == "2":
        sample_path = "sample_auth.log"
        generate_sample_log(sample_path)
        analyze_log(sample_path, threshold=3)
        return

    if choice != "1":
        print("[!] Invalid option.")
        sys.exit(1)

    filepath = input("Enter log file path (e.g., /var/log/auth.log): ").strip()
    raw_thresh = input("Failed attempt alert threshold (default 5): ").strip()
    threshold = int(raw_thresh) if raw_thresh.isdigit() and int(raw_thresh) > 0 else 5
    analyze_log(filepath, threshold)


if __name__ == "__main__":
    main()