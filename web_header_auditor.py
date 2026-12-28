import ssl
import sys
import urllib.error
import urllib.request

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS connections (prevents SSL stripping / MITM).",
    "Content-Security-Policy": "Restricts resource loading (mitigates XSS & data injection).",
    "X-Frame-Options": "Prevents clickjacking attacks inside iframes.",
    "X-Content-Type-Options": "Prevents MIME-type sniffing (should be 'nosniff').",
    "Referrer-Policy": "Controls how much referrer information is shared.",
    "Permissions-Policy": "Restricts browser features (camera, mic, geolocation).",
}

INFO_LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version"]


def normalize_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        return f"https://{url}"
    return url


def audit_headers(target_url: str) -> None:
    url = normalize_url(target_url)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "CybersecTools-HeaderAuditor/1.0"},
        method="GET",
    )

    context = ssl.create_default_context()

    try:
        with urllib.request.urlopen(req, timeout=8, context=context) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
            status_code = response.status
            final_url = response.geturl()
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()}
        status_code = e.code
        final_url = e.geturl()
    except Exception as e:
        print(f"[!] Connection failed: {e}")
        sys.exit(1)

    print("=" * 70)
    print("               HTTP SECURITY HEADER AUDITOR")
    print("=" * 70)
    print(f"Target URL   : {final_url}")
    print(f"HTTP Status  : {status_code}")
    print("-" * 70)

    present_count = 0
    print("[*] Security Headers Check:")
    for header, description in SECURITY_HEADERS.items():
        value = headers.get(header.lower())
        if value:
            present_count += 1
            print(f"  [+] PRESENT : {header}: {value[:55]}")
        else:
            print(f"  [-] MISSING : {header} -> {description}")

    print("-" * 70)
    print("[*] Information Disclosure Check:")
    leaks_found = False
    for leak_header in INFO_LEAK_HEADERS:
        value = headers.get(leak_header.lower())
        if value:
            leaks_found = True
            print(f"  [!] EXPOSED : {leak_header}: {value}")
    if not leaks_found:
        print("  [+] No obvious server version headers exposed.")

    score = int((present_count / len(SECURITY_HEADERS)) * 100)
    print("-" * 70)
    print(f"Security Header Score : {present_count}/{len(SECURITY_HEADERS)} ({score}%)")
    print("=" * 70)


def main() -> None:
    target = input("Enter target domain or URL (e.g., example.com): ").strip()
    if not target:
        print("[!] Target URL cannot be empty.")
        sys.exit(1)
    audit_headers(target)


if __name__ == "__main__":
    main()