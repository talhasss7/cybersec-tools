import socket
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
    443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 8080, 8443
]


def scan_port(target_ip: str, port: int, timeout: float = 0.5) -> tuple[int, str] | None:
    """Attempts a TCP connection to a single port and returns port + service name if open."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if sock.connect_ex((target_ip, port)) == 0:
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"
            return port, service
    return None


def main() -> None:
    target = input("Enter target IP or hostname: ").strip()
    if not target:
        print("[!] Target cannot be empty.")
        sys.exit(1)

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve hostname: {target}")
        sys.exit(1)

    print("-" * 50)
    print(f"Scanning target : {target} ({target_ip})")
    print(f"Started at      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 50)

    open_ports = []
    try:
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(scan_port, target_ip, port) for port in COMMON_PORTS]
            for future in futures:
                result = future.result()
                if result:
                    open_ports.append(result)
                    print(f"[+] Port {result[0]:<5} OPEN   ({result[1]})")
    except KeyboardInterrupt:
        print("\n[!] Scan aborted by user.")
        sys.exit(0)

    print("-" * 50)
    print(f"Scan complete. {len(open_ports)} open port(s) found.")


if __name__ == "__main__":
    main()