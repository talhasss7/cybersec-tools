# Cybersec Tools

A lightweight collection of Python-based network reconnaissance and security auditing utilities built using Python's standard library.

## Tools

### 1. Multi-Threaded TCP Port Scanner (`port_scanner.py`)
Scans common critical TCP ports on a target IPv4 address or hostname and performs basic service banner grabbing.

**Features:**
- Concurrent scanning via `ThreadPoolExecutor`
- Automatic service identification (`getservbyport`)
- Service banner & HTTP `Server` header extraction
- Zero external dependencies (Python 3.10+ standard library only)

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

## Legal Disclaimer
These tools are developed strictly for educational purposes and authorized security testing. Unauthorized scanning of networks or systems is illegal.