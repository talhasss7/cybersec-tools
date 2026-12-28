# Cybersec Tools

A lightweight collection of Python-based network reconnaissance, cryptography, web auditing, and defensive security utilities built entirely using Python's standard library.

## Quick Start (Unified CLI)
Launch all tools from a single interactive menu:
```bash
python toolkit.py
```

## Tools

### 1. Multi-Threaded TCP Port Scanner (`port_scanner.py`)
Scans common critical TCP ports on a target IPv4 address or hostname and performs service banner grabbing.

**Features:**
- Concurrent scanning via `ThreadPoolExecutor`
- Automatic service identification (`getservbyport`)
- Service banner & HTTP `Server` header extraction

**Usage:**
```bash
python port_scanner.py
```

---

### 2. Password Security & Entropy Analyzer (`password_analyzer.py`)
Evaluates password strength using bit entropy calculations, estimates offline GPU brute-force crack times, detects predictable patterns, and generates cryptographically secure passwords.

**Features:**
- Pool-based bit entropy calculation ($E = L \times \log_2(R)$)
- Offline GPU brute-force crack time estimation
- Structural weakness & common pattern detection
- Cryptographically secure password generation via `secrets`
- Hidden terminal input (`getpass`) for shoulder-surfing protection

**Usage:**
```bash
python password_analyzer.py
```

---

### 3. SOC Authentication Log Analyzer (`log_analyzer.py`)
Parses SSH/system authentication logs to detect brute-force login attempts, flag suspicious IP addresses exceeding thresholds, and identify targeted usernames.

**Features:**
- Regex-based failed login extraction
- Configurable brute-force alert threshold
- Top targeted username ranking
- Built-in sample log generator for offline testing

**Usage:**
```bash
python log_analyzer.py
```

---

### 4. File Integrity Monitor (`fim.py`)
Computes SHA-256 cryptographic hashes for all files in a directory to establish a trusted baseline and detect unauthorized modifications, additions, or deletions.

**Features:**
- Chunked SHA-256 hashing (`hashlib`) for memory efficiency
- JSON-based baseline storage
- Instant detection of modified, newly created, and deleted files

**Usage:**
```bash
python fim.py
```

---

### 5. HTTP Security Header Auditor (`web_header_auditor.py`)
Inspects target web applications for missing defensive HTTP response headers and server version information leakage.

**Features:**
- Audits HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy
- Flags exposed `Server` and `X-Powered-By` headers
- Calculates an overall security header posture score

**Usage:**
```bash
python web_header_auditor.py
```

---

### 6. Multi-Threaded Subdomain Enumerator (`subdomain_enumerator.py`)
Discovers active subdomains for a target root domain via concurrent DNS resolution using a built-in or custom wordlist.

**Features:**
- Fast concurrent DNS lookups via `ThreadPoolExecutor`
- Built-in common infrastructure wordlist + custom wordlist support
- Direct IPv4 resolution mapping

**Usage:**
```bash
python subdomain_enumerator.py
```

## Legal Disclaimer
These tools are developed strictly for educational purposes and authorized security testing. Unauthorized scanning of networks or systems is illegal.