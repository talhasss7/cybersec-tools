import sys

import fim
import log_analyzer
import password_analyzer
import port_scanner
import subdomain_enumerator
import web_header_auditor


def print_banner() -> None:
    print("=" * 60)
    print("           CYBERSEC TOOLS - UNIFIED CLI")
    print("=" * 60)
    print("Authorized educational and security testing use only.\n")


def main() -> None:
    print_banner()
    while True:
        print("[1] Multi-Threaded TCP Port Scanner")
        print("[2] Password Security & Entropy Analyzer")
        print("[3] SOC Authentication Log Analyzer")
        print("[4] File Integrity Monitor (SHA-256)")
        print("[5] HTTP Security Header Auditor")
        print("[6] Multi-Threaded Subdomain Enumerator")
        print("[0] Exit")
        choice = input("\nSelect a tool (0-6): ").strip()
        if choice == "1": port_scanner.main()
        elif choice == "2": password_analyzer.main()
        elif choice == "3": log_analyzer.main()
        elif choice == "4": fim.main()
        elif choice == "5": web_header_auditor.main()
        elif choice == "6": subdomain_enumerator.main()
        elif choice == "0":
            print("Exiting Cybersec Tools...")
            sys.exit(0)
        else:
            print("[!] Invalid selection. Please choose 0-6.")
        input("\nPress Enter to return to menu...")
        print("-" * 60)
        
if __name__ == "__main__":
    main()