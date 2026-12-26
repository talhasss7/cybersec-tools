import socket
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
    443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 8080, 8443
]


def grab_banner(sock: socket.socket, target: str, port: int) -> str:
    """Attempts to read the service banner from an open TCP socket."""
    try:
        if port in (80, 8080):
            request = f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
            sock.sendall(request.encode())
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        if not banner:
            return "No banner"
        for line in banner.splitlines():
            if line.lower().startswith("server:"):
                return line.strip()
        return banner.splitlines()[0][:60]
    except (socket.timeout, OSError):
        return "No banner"


def scan_port(target: str, target_ip: str, port: int, timeout: float = 0.8) -> tuple[int, str, str] | None:
    """Scans a single TCP port and grabs its service banner if open."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if sock.connect_ex((target_ip, port)) == 0:
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"
            banner = grab_banner(sock, target, port)
            return port, service, banner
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

    print("-" * 65)
    print(f"Scanning target : {target} ({target_ip})")
    print(f"Started at      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 65)

    open_ports = []
    try:
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(scan_port, target, target_ip, port) for port in COMMON_PORTS]
            for future in futures:
                result = future.result()
                if result:
                    open_ports.append(result)
                    port, service, banner = result
                    print(f"[+] Port {port:<5} OPEN   ({service:<12}) | {banner}")
    except KeyboardInterrupt:
        print("\n[!] Scan aborted by user.")
        sys.exit(0)

    print("-" * 65)
    print(f"Scan complete. {len(open_ports)} open port(s) found.")


if __name__ == "__main__":
    main()