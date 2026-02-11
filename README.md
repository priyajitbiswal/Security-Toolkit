# Security Toolkit

A unified command-line tool for common security tasks: password strength, email validation, URL analysis, file integrity, 2FA, Base64, secret detection, JWT decoding, UUID/random generation, certificate info, WHOIS, IP geolocation, QR codes, and username availability.

---

## Quick Start

```bash
uv sync
uv run python main.py password "your_password"
uv run python main.py email user@example.com
uv run python main.py url https://example.com
```

---

## All Tools

| Command | What It Does |
|---------|--------------|
| `password [pwd]` | Score strength, check breaches (HIBP), estimate crack time |
| `password -g` | Generate strong password and passphrase |
| `email [addr]` | Validate format, disposable domains, typos |
| `url [url]` | Phishing check, typosquatting, HTTPS |
| `file hash <path>` | Compute file hash (MD5, SHA-256, etc.) |
| `file create-baseline <dir>` | Create integrity manifest |
| `file verify <dir>` | Verify files against manifest |
| `2fa generate-codes` | Generate backup codes |
| `2fa totp [secret]` | Get current TOTP code |
| `base64 encode/decode [text]` | Encode or decode Base64 |
| `secret scan [file]` | Detect API keys and secrets |
| `jwt decode [token]` | Decode JWT (header, payload, expiry) |
| `uuid [-n N]` | Generate UUIDs |
| `random [-l N] [-c charset]` | Generate random strings |
| `cert [domain]` | SSL/TLS certificate info |
| `whois [domain]` | Domain registration info |
| `ip [address]` | IP geolocation |
| `qr generate [text] -o file` | Create QR code |
| `qr decode [image]` | Decode QR, optionally validate URL |
| `username [name]` | Check availability (GitHub, Reddit, GitLab) |

Add `-j` or `--json` for machine-readable output where supported.

---

## Requirements

- **Python 3.9+**
- **uv** (recommended) or **pip**

### Install with uv

```bash
uv sync
uv run python main.py password "test"
```

### Install with pip

```bash
pip install -r requirements.txt
python main.py password "test"
```

---

## Architecture

- **Modular:** Each tool is a separate Python package under the project root.
- **Lazy imports:** Modules are imported only when their command is invoked (reduces startup time).
- **Unified CLI:** Single entry point (`main.py`) with argparse subparsers.
- **Graceful degradation:** Optional dependencies (requests, pyotp, etc.) are tried at runtime; tools work without them with reduced functionality.

### Error Handling

- **Success:** Exit code 0.
- **Error:** `sys.exit(1)` for file not found, manifest not found, QR generate failure, secret scan file error.
- **User input missing:** Prompts for input; if still empty, returns without exit (interactive flow).

---

## Tool Details

### Password

- **Scoring (0–100):** Length, character variety, entropy, minus weak patterns and common words
- **Levels:** Very Strong (80+), Strong (60+), Moderate (40+), Weak (20+), Very Weak (&lt;20)
- **HIBP:** With `requests`, checks 600M+ leaked passwords via k-anonymity (only hash prefix sent)

### Email

- **Checks:** Format (RFC 5322-ish), disposable domains, role addresses (admin@, info@), common typos (gmail.con → gmail.com)

### URL

- **Checks:** Typosquatting (goog1e.com), suspicious TLDs (.tk, .xyz), HTTP vs HTTPS, phishing keywords in path, subdomain tricks. `-f` follows redirects.

### File

- **Algorithms:** `-a md5|sha1|sha256|sha512` (default: sha256)
- **Workflow:** `create-baseline` → saves `manifest.json` → `verify` compares current hashes

### 2FA

- **Backup codes:** Format `XXXX-XXXX`, avoids 0/O/1/l/I
- **TOTP:** 6-digit code, changes every 30 seconds (pyotp or built-in fallback)

### Secret

- **Detects:** AWS keys, GitHub tokens, Stripe keys, Bearer tokens, JWTs, private keys, passwords in configs. Uses regex; may have false positives.

### JWT

- **Note:** Decodes only; does **not** verify the signature. Use for inspection, not validation of untrusted tokens.

### Random

- **Charsets:** `alphanumeric` (default), `hex`, `url-safe`, `readable` (avoids 0/O/1/l/I)

---

## Testing

```bash
uv run python run_tests.py
```

36 tests across all tools.

---

## Using as a Library

```python
from password import calculate_security_score, generate_password
from password.utils import load_dictionary
result = calculate_security_score("MyPass123", load_dictionary())

from email_validator import validate_email
result = validate_email("user@gmail.com")

from url_analyzer import analyze_url
result = analyze_url("https://example.com")

from file_integrity import create_manifest, verify_manifest
manifest = create_manifest("./myproject")
result = verify_manifest("./myproject", manifest)

from twofa import generate_backup_codes, get_current_code
codes = generate_backup_codes(5)
code = get_current_code("SECRET")

from base64_tool import encode_base64, decode_base64
encoded, err = encode_base64("hello")

from secret_detector import scan_text, scan_file
result = scan_text("api_key=sk_live_xxx")

from jwt_decoder import decode_jwt
result = decode_jwt("eyJ...")

from uuid_gen import generate_uuids
from random_gen import generate_random_string

from certificate_info import get_certificate_info
from whois_lookup import lookup_domain
from ip_geolocation import lookup_ip

from qr_tool import generate_qr, decode_qr
from username_checker import check_username
```

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| "No module named 'password'" | Run from project root where `main.py` is |
| Manifest not found | Run `create-baseline` before `verify` |
| HIBP not working | `uv sync` or `pip install requests` |
| TOTP returns "Error" | Check secret (base32, no spaces); install pyotp |
| QR decode fails on Windows | pyzbar needs libzbar DLL; QR generate works without it |
| Cert fails for self-signed | Uses standard SSL verification |

---

## Project Structure

```
password_cracker/
├── main.py              # CLI entry point
├── run_tests.py         # Test suite
├── pyproject.toml       # Dependencies (uv)
├── requirements.txt    # Dependencies (pip)
├── password/            # Password strength, HIBP, generator
├── email_validator/     # Email validation
├── url_analyzer/        # URL/phishing analysis
├── file_integrity/      # File hashing, manifests
├── twofa/               # Backup codes, TOTP
├── base64_tool/         # Base64 encode/decode
├── secret_detector/     # API key/secret detection
├── jwt_decoder/         # JWT decoder
├── uuid_gen/            # UUID generator
├── random_gen/          # Random string generator
├── certificate_info/    # SSL/TLS certificate info
├── whois_lookup/        # Domain WHOIS
├── ip_geolocation/      # IP geolocation
├── qr_tool/             # QR generate/decode
└── username_checker/   # Username availability
```

---

## Glossary

| Term | Meaning |
|------|---------|
| **Hash** | One-way function: same input → same output |
| **HIBP** | Have I Been Pwned — leaked password database |
| **TOTP** | Time-based One-Time Password (6 digits, 30 sec) |
| **Typosquatting** | Domain that mimics another (goog1e.com) |
| **Entropy** | Randomness measure; higher = harder to guess |
| **Manifest** | File listing paths and hashes |
| **Base32** | Encoding used for TOTP secrets |
| **UUID** | Universally Unique Identifier |
| **WHOIS** | Domain registration lookup protocol |

---

## Notes

- **QR decode** on Windows may need libzbar DLL; QR generate works without it.
- **HIBP** uses k-anonymity; your full password never leaves your computer.
- **Exit codes:** 0 = success, 1 = error (for scripting).

---

**See [DOCUMENTATION.md](DOCUMENTATION.md)** for in-depth implementation details, algorithms, code structure, and every feature of the Security Toolkit.

*For educational and personal use.*
