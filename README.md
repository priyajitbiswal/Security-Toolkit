# 🛡️ Security Toolkit


A modular, high-performance security auditing and utility toolkit built in Python 3.9+. It includes **15 CLI modules (30+ specialized security tools)** and a **Dark-Themed Cyber Terminal Web Frontend** to test, audit, and inspect security parameters in real time.

---

## 🌐 Cyber Terminal Web Frontend

The project includes an isolated, dark-themed **Cyber Terminal Web UI** with zero external backend dependencies.

```bash
# Launch the frontend server
uv run python frontend/server.py --port 8080
```
Open **[http://127.0.0.1:8080](http://127.0.0.1:8080)** in your browser to access the 4 interactive views:

### 1. Interactive Terminal Shell (`>_`)
Full command-line emulator with history (`Up`/`Down`), Tab autocomplete, quick chips, and colorized output.
![Terminal Shell](frontend/assets/1.png)

### 2. Visual Tool Workbenches (`⚡`)
Interactive GUI cards, sample presets, and parameter forms for all 15 modules.
![Visual Workbenches](frontend/assets/2.png)

### 3. Automated Test Suite Runner (`🧪`)
One-click runner for the 36-test integration suite with live progress bars and status badges.
![Test Suite](frontend/assets/3.png)

### 4. Built-in Documentation & Cheatsheet (`📖`)
Integrated CLI cheatsheet and schema guide.
![Documentation](frontend/assets/4.png)

---

## ⚡ Quick Start

### 1. Install & Sync with `uv` (Recommended)
```bash
# Clone the repository
git clone https://github.com/priyajitbiswal/Security-Toolkit.git
cd Security-Toolkit

# Synchronize isolated dependencies
uv sync
```

*(Alternatively with standard pip: `pip install -r requirements.txt`)*

### 2. Run CLI Commands
```bash
# Audit password strength and HIBP breach status
uv run python main.py password "P@ssw0rd2026!" -j

# Scan a URL for typosquatting and phishing keywords
uv run python main.py url "http://goog1e.com/login" -j

# Compute live RFC 6238 TOTP code
uv run python main.py 2fa totp "JBSWY3DPEHPK3PXP"
```

---

## 🛠️ Complete Tools Reference

The toolkit groups **30+ security features** into **15 CLI modules**:

| Module | Subcommands / Actions | Description | Example Command |
|:---|:---|:---|:---|
| **`password`** | `[password]`, `-g`, `-j` | Shannon entropy scoring (0–100), brute-force crack time across 4 hardware tiers, HIBP $k$-anonymity breach check, Levenshtein distance dictionary matching, password & passphrase generation. | `python main.py password "MyPass123" -j` |
| **`email`** | `[email]`, `-j` | RFC 5321/5322 validation, 24+ disposable email domain detector, 12 role-based address classifier (admin, support, etc.), and domain typo fixer. | `python main.py email user@gmial.com -j` |
| **`url`** | `[url]`, `-f`, `-j` | Phishing keyword scanner, brand typosquatting regexes, IDN Punycode decoding, suspicious TLD checker, subdomain spoofing detector, and HTTP redirect tracer (`-f`). | `python main.py url http://goog1e.com -j` |
| **`file`** | `hash`, `create-baseline`, `verify`, `-a`, `-j` | 64 KB chunked hashing (MD5, SHA-1, SHA-256, SHA-512) and directory baseline snapshot creation & diff verification (`manifest.json`). | `python main.py file verify ./myproject -j` |
| **`2fa`** | `generate-codes`, `totp`, `-n` | Disambiguated 8-character backup codes (`XXXX-XXXX`) and RFC 6238 TOTP computation with pure Python HMAC-SHA1 fallback. | `python main.py 2fa totp JBSWY3DPEHPK3PXP` |
| **`base64`** | `encode`, `decode`, `[text]`, `-j` | UTF-8 string encoding and decoding with automatic padding normalization and invalid character error trapping. | `python main.py base64 decode "aGVsbG8=" -j` |
| **`secret`** | `scan`, `[file]`, `-t`, `-j` | Credential leak detection for AWS, GitHub, Slack, Stripe, JWTs, Private Keys, and config secrets with snippet redaction. | `python main.py secret scan config.json -j` |
| **`jwt`** | `decode`, `[token]`, `-j` | Offline Base64URL header/payload claims inspection and UNIX epoch expiration timestamp evaluation (`exp`). | `python main.py jwt decode "eyJ..." -j` |
| **`uuid`** | `-n`, `-j` | Cryptographically random RFC 4122 Version 4 UUID batch generation (bounded 1–100). | `python main.py uuid -n 5 -j` |
| **`random`** | `-l`, `-c`, `-j` | Cryptographically secure random tokens across `alphanumeric`, `hex`, `url-safe`, and `readable` charsets (length 1–1024). | `python main.py random -l 32 -c hex -j` |
| **`cert`** | `[domain]`, `-j` | Port 443 TLS socket handshake, X.509 subject/issuer distinguished name parser, SAN extractor, and validity date window auditor. | `python main.py cert example.com -j` |
| **`whois`** | `[domain]`, `-j` | Domain WHOIS registry query for registrar, creation, update, expiration dates, and authoritative nameservers. | `python main.py whois example.com -j` |
| **`ip`** | `[ip]`, `-j` | IP geolocation, ASN, Organization, coordinates, and local timezone lookup with localhost/loopback interception. | `python main.py ip 8.8.8.8 -j` |
| **`qr`** | `generate`, `decode`, `-o`, `-v`, `-j` | High-contrast QR code image PNG generation and barcode matrix decoding with integrated URL safety audit (`-v`). | `python main.py qr generate "https://example.com" -o qr.png` |
| **`username`** | `[username]`, `-j` | Multi-platform OSINT username availability check across GitHub, Reddit, and GitLab REST endpoints. | `python main.py username myuser -j` |

*Pass `-j` or `--json` to any command for clean, machine-readable JSON output.*

---

## 🧪 Automated Testing & Verification

The project includes an end-to-end integration test harness covering all 15 modules, JSON output schemas, and error boundaries:

```bash
uv run python run_tests.py
```

```
============================================================
Security Toolkit - Full Test Suite
============================================================
  OK   Password strength
  OK   Password generate
  OK   Password JSON
  OK   Email validator
  OK   Email invalid JSON
  OK   URL analyzer
  OK   URL typosquatting JSON
  OK   File hash
  OK   File hash MD5
  OK   2FA backup codes
  OK   2FA TOTP
  OK   Base64 encode
  OK   Base64 decode
  OK   Base64 invalid JSON
  OK   Secret detector
  OK   Secret JSON
  OK   Secret nonexistent file
  OK   JWT decoder
  OK   JWT invalid JSON
  OK   UUID generator
  OK   UUID JSON
  OK   Random hex
  OK   Random url-safe JSON
  OK   Certificate info
  OK   Certificate JSON
  OK   WHOIS lookup
  OK   WHOIS JSON
  OK   IP geolocation
  OK   IP localhost JSON
  OK   Username checker
  OK   Username JSON
  OK   File create-baseline
  OK   File verify
  OK   QR generate
  OK   QR decode
  OK   File hash nonexistent (exits 1 on error)
============================================================
Results: 36 passed, 0 failed
============================================================
```

---

## 🐍 Python Library / SDK Usage

All tools are modular Python packages that can be imported directly into other projects:

```python
# Password Security & Generation
from password import calculate_security_score, generate_password
from password.utils import load_dictionary
score_info = calculate_security_score("MySecretPass123!", load_dictionary())

# Email Validation & Disposable Check
from email_validator import validate_email
email_res = validate_email("user@mailinator.com")
print(email_res.is_disposable)  # True

# Phishing & Homoglyph URL Analysis
from url_analyzer import analyze_url
url_res = analyze_url("http://goog1e.com/login")
print(url_res.safe, url_res.issues)  # False, ['Possible typosquatting of google']

# File Integrity Baselines
from file_integrity import create_manifest, verify_manifest
baseline = create_manifest("./my_app")
diff = verify_manifest("./my_app", baseline)

# 2FA Backup Codes & TOTP
from twofa import generate_backup_codes, get_current_code
codes = generate_backup_codes(count=10)
totp_now = get_current_code("JBSWY3DPEHPK3PXP")

# Secret Leak Detection
from secret_detector import scan_text
leaks = scan_text("AWS_KEY=AKIA1234567890ABCDEF")
print(leaks.found, leaks.secrets)

# Offline JWT Claims Decoding
from jwt_decoder import decode_jwt
jwt_res = decode_jwt("eyJhbGciOi...")
print(jwt_res.payload, jwt_res.expired)
```

---

## 📂 Project Structure

```
Security-Toolkit/
├── main.py                     # Central CLI parser and module dispatcher
├── run_tests.py                # Automated integration test runner (36 tests)
├── pyproject.toml              # Dependencies and metadata (uv compatible)
├── requirements.txt           # Standard pip dependency requirements
├── DOCUMENTATION.md            # In-depth technical architecture documentation
├── README.md                   # Project overview and user guide
│
├── frontend/                   # Dark-themed Cyber Terminal Web Frontend
│   ├── server.py               # Zero-dependency API bridge server
│   ├── index.html              # Cyber terminal UI & visual workbenches
│   ├── index.css               # Neon phosphor glassmorphism styles
│   ├── app.js                  # Terminal emulator, history, and workbench logic
│   └── assets/                 # UI screenshots and visual assets
│
├── password/                   # Entropy, scoring, crack times, similarity, generator
├── email_validator/            # RFC validation, disposable domains, typo suggestions
├── url_analyzer/               # Phishing detector, IDN/punycode, redirect tracer
├── file_integrity/             # Chunked file hashing, manifest baseline & verifier
├── twofa/                      # Disambiguated backup codes & RFC 6238 TOTP
├── base64_tool/                # Base64 string encoder / decoder
├── secret_detector/            # Multi-provider credential & API key leak scanner
├── jwt_decoder/                # Offline JWT header/claims/expiration inspector
├── uuid_gen/                   # RFC 4122 Version 4 UUID generator
├── random_gen/                 # Cryptographic token generator (4 charsets)
├── certificate_info/           # Remote SSL/TLS X.509 certificate inspector
├── whois_lookup/               # Domain WHOIS registry query tool
├── ip_geolocation/             # IP network intelligence & geolocation lookup
├── qr_tool/                    # QR image generator & security-validating decoder
└── username_checker/           # GitHub, Reddit, and GitLab OSINT reconnaissance
```

---

## 📖 Deep-Dive Documentation

For detailed mathematical models (Shannon entropy, Levenshtein DP algorithms, dynamic truncation), full JSON schemas, and developer extension guides, see **[DOCUMENTATION.md](DOCUMENTATION.md)**.

---
*Security Toolkit — Built for security researchers, developers, and system administrators.*
