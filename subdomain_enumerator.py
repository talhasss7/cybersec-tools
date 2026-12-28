from concurrent.futures import ThreadPoolExecutor
import os
import socket
import sys

DEFAULT_WORDLIST = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "m", "shop", "ftp", "test", "portal",
    "admin", "api", "dev", "staging", "app", "cdn", "cloud", "git",
    "db", "status", "auth", "sso", "beta", "internal", "docs", "support"
]


def resolve_subdomain(sub: str, domain: str) -> tuple[str, str] | None:
    """Attempts to resolve a subdomain to an IPv4 address via DNS."""
    fqdn = f"{sub}.{domain}"
    try:
        ip_addr = socket.gethostbyname(fqdn)
        return fqdn, ip_addr
    except socket.gaierror:
        return None


def load_wordlist(filepath: str) -> list[str]:
    if not filepath:
        return DEFAULT_WORDLIST
    if not os.path.isfile(filepath):
        print(f"[!] Wordlist file not found: {filepath}")
        sys.exit(1)
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def main() -> None:
    domain = input("Enter root domain (e.g., example.com): ").strip().lower()
    domain = domain.removeprefix("http://").removeprefix("https://").split("/")[0]
    if not domain or "." not in domain:
        print("[!] Please enter a valid root domain.")
        sys.exit(1)

    wl_path = input("Custom wordlist path (press Enter for built-in list): ").strip()
    subdomains = load_wordlist(wl_path)

    print("=" * 65)
    print("           MULTI-THREADED SUBDOMAIN ENUMERATOR")
    print("=" * 65)
    print(f"Target Domain  : {domain}")
    print(f"Wordlist Size  : {len(subdomains)} entries")
    print("-" * 65)

    discovered: list[tuple[str, str]] = []
    try:
        with ThreadPoolExecutor(max_workers=40) as executor:
            futures = [executor.submit(resolve_subdomain, sub, domain) for sub in subdomains]
            for future in futures:
                result = future.result()
                if result:
                    discovered.append(result)
                    fqdn, ip_addr = result
                    print(f"[+] FOUND : {fqdn:<32} -> {ip_addr}")
    except KeyboardInterrupt:
        print("\n[!] Enumeration aborted by user.")
        sys.exit(0)

    print("-" * 65)
    print(f"Enumeration complete. {len(discovered)} active subdomain(s) discovered.")
    print("=" * 65)


if __name__ == "__main__":
    main()