# Security Toolkit — Comprehensive Technical Documentation

The **Security Toolkit** is a modular, high-performance, command-line security auditing and utility suite built in Python 3.9+. It provides developer- and sysadmin-centric tools for password entropy auditing, phishing detection, file integrity baselines, secret leak detection, JWT decoding, TOTP/2FA computation, SSL/TLS inspection, WHOIS querying, IP geolocation, QR code processing, and OSINT username reconnaissance.

---

## Table of Contents

1. [Architectural Overview & Design Principles](#1-architectural-overview--design-principles)
2. [Project File Hierarchy](#2-project-file-hierarchy)
3. [CLI Dispatcher & Main Entry Point (`main.py`)](#3-cli-dispatcher--main-entry-point-mainpy)
4. [Module 1: Password Strength Auditor & Generator (`password/`)](#4-module-1-password-strength-auditor--generator-password)
5. [Module 2: Email Validator & Sanitizer (`email_validator/`)](#5-module-2-email-validator--sanitizer-email_validator)
6. [Module 3: URL & Phishing Analyzer (`url_analyzer/`)](#6-module-3-url--phishing-analyzer-url_analyzer)
7. [Module 4: File Integrity & Manifest Verifier (`file_integrity/`)](#7-module-4-file-integrity--manifest-verifier-file_integrity)
8. [Module 5: Two-Factor Authentication — TOTP & Backup Codes (`twofa/`)](#8-module-5-two-factor-authentication--totp--backup-codes-twofa)
9. [Module 6: Base64 Encoder / Decoder (`base64_tool/`)](#9-module-6-base64-encoder--decoder-base64_tool)
10. [Module 7: Secret & API Key Leak Detector (`secret_detector/`)](#10-module-7-secret--api-key-leak-detector-secret_detector)
11. [Module 8: JWT Inspector & Claims Decoder (`jwt_decoder/`)](#11-module-8-jwt-inspector--claims-decoder-jwt_decoder)
12. [Module 9: UUID Generator (`uuid_gen/`)](#12-module-9-uuid-generator-uuid_gen)
13. [Module 10: Cryptographic Random String Generator (`random_gen/`)](#13-module-10-cryptographic-random-string-generator-random_gen)
14. [Module 11: SSL/TLS Certificate Inspector (`certificate_info/`)](#14-module-11-ssltls-certificate-inspector-certificate_info)
15. [Module 12: Domain WHOIS Lookup (`whois_lookup/`)](#15-module-12-domain-whois-lookup-whois_lookup)
16. [Module 13: IP Geolocation & Network Intelligence (`ip_geolocation/`)](#16-module-13-ip-geolocation--network-intelligence-ip_geolocation)
17. [Module 14: QR Code Generator & Decoder with URL Safety (`qr_tool/`)](#17-module-14-qr-code-generator--decoder-with-url-safety-qr_tool)
18. [Module 15: Social & Developer Username Checker (`username_checker/`)](#18-module-15-social--developer-username-checker-username_checker)
19. [Verification Suite & Automated Testing (`run_tests.py`)](#19-verification-suite--automated-testing-run_testspy)
20. [Dependency & Environment Management (`uv`, `pip`)](#20-dependency--environment-management-uv-pip)
21. [Developer Guide: Adding New Security Tools](#21-developer-guide-adding-new-security-tools)

---

## 1. Architectural Overview & Design Principles

The Security Toolkit is built with the following core architectural paradigms:

* **Strict Modularity:** Every security capability lives in its own dedicated package containing focused, single-responsibility modules.
* **Zero Overhead / Lazy Imports:** Heavy external dependencies (`requests`, `qrcode`, `pyzbar`, `pyotp`, `python-whois`, `idna`, `PIL`) and submodules are imported strictly on demand inside subparser handlers (`cmd_*`). Executing `python main.py uuid` executes instantly without loading networking or imaging stacks.
* **Graceful Degradation & Fallbacks:** Where external C-libraries or networking libraries might be unavailable (e.g., pure Python RFC 6238 TOTP fallback without `pyotp`, manual IDN parsing without `idna`, or Windows installations missing `libzbar`), the toolkit degrades gracefully or provides native fallbacks.
* **Dual Interface Mode:** Every module supports human-readable terminal output with ASCII headers and structured indicators, as well as strict, machine-readable JSON (`-j` / `--json`) for programmatic composition and CI/CD integration.
* **Interactive & Headless Support:** Commands accept command-line positional arguments, flags, and options, but automatically drop into interactive prompts (`input()`) or consume standard input (`sys.stdin`) when arguments are omitted.
* **Uniform Error Conventions:** Deterministic exit codes are enforced throughout the CLI (`0` for success, `1` for critical operational or missing file errors).

```
                       ┌───────────────────────────────┐
                       │           main.py             │
                       │   Unified CLI & Dispatcher    │
                       └──────────────┬────────────────┘
                                      │
         ┌────────────────────────────┼────────────────────────────┐
         ▼                            ▼                            ▼
  ┌──────────────┐             ┌──────────────┐             ┌──────────────┐
  │   password   │             │   url_auth   │             │ file_integ   │
  │  - analyzer  │             │  - analyzer  │             │  - hasher    │
  │  - scoring   │             │  - idna/tlds │             │  - manifest  │
  │  - time_est  │             └──────────────┘             └──────────────┘
  │  - similarity│                    │                            │
  │  - generator │             ┌──────┴───────┐             ┌──────┴───────┐
  │  - hibp_api  │             │ qr_tool (URL)│             │ secret_scan  │
  └──────────────┘             └──────────────┘             └──────────────┘
         │                            │                            │
         └────────────────────────────┼────────────────────────────┘
                                      ▼
                       ┌──────────────────────────────┐
                       │  Dual Format: Human / JSON   │
                       └──────────────────────────────┘
```

---

## 2. Project File Hierarchy

```
Security-Toolkit/
├── main.py                     # Central CLI parser, subcommands, and dispatch logic
├── run_tests.py                # Automated integration and regression test runner (36 tests)
├── pyproject.toml              # Modern Python packaging and dependency specifications (uv compatible)
├── requirements.txt           # Standard pip dependency requirements
├── .python-version             # Python version pin (3.9)
├── .gitignore                  # Git repository exclusion rules
├── README.md                   # Quickstart guide and user overview
├── DOCUMENTATION.md            # Comprehensive technical documentation
│
├── password/                   # Password strength audit, entropy, Levenshtein distance, generator
│   ├── __init__.py
│   ├── analyzer.py             # Feature extraction, entropy calculation, weak pattern detector
│   ├── scoring.py              # 0-100 scoring model, categorization, recommendations, text formatting
│   ├── time_estimator.py       # Combinatorial brute-force calculation across hardware tiers
│   ├── similarity.py           # Dynamic programming Levenshtein distance for dictionary matching
│   ├── generator.py            # Cryptographic & high-entropy password/passphrase generators
│   ├── hibp_checker.py         # Have I Been Pwned k-Anonymity SHA-1 range API client
│   └── utils.py                # Common password dictionary loader
│
├── email_validator/            # Email syntax, RFC constraints, disposable domain & role filter
│   ├── __init__.py
│   ├── validator.py            # Regex validation, local/domain length checks, typo suggestions
│   └── disposable.py           # Disposable domain blacklist, role prefixes, typo mappings
│
├── url_analyzer/               # Phishing detection, punycode/IDN, typosquatting, redirect tracer
│   ├── __init__.py
│   └── analyzer.py             # URL parser, brand spoofing heuristic, suspicious TLD checker
│
├── file_integrity/             # File hashing, directory baseline creation, change detection
│   ├── __init__.py
│   ├── hasher.py               # Streaming chunked hashing (MD5, SHA-1, SHA-256, SHA-512)
│   └── manifest.py             # Recursive baseline generator, manifest serializer & diff verifier
│
├── twofa/                      # Two-Factor Authentication generator and validator
│   ├── __init__.py
│   ├── backup_codes.py         # RFC-compliant disambiguated backup code generator (XXXX-XXXX)
│   └── totp.py                 # RFC 6238 TOTP computation (pyotp + pure Python HMAC-SHA1 fallback)
│
├── base64_tool/                # Base64 string encoding and decoding
│   ├── __init__.py
│   └── encoder.py              # UTF-8 Base64 conversion, padding validation, error handling
│
├── secret_detector/            # High-confidence credential and API key leak scanner
│   ├── __init__.py
│   ├── detector.py             # Stream/file scanner, snippet masking, line-number tracker
│   └── patterns.py             # Regex signatures for AWS, GitHub, Slack, Stripe, JWT, Private Keys
│
├── jwt_decoder/                # JSON Web Token offline inspector
│   ├── __init__.py
│   └── decoder.py              # Base64URL segment decoding, header/payload JSON parsing, exp validator
│
├── uuid_gen/                   # UUIDv4 generation
│   ├── __init__.py
│   └── generator.py            # Batch UUIDv4 generation with integer bounding
│
├── random_gen/                 # Cryptographically secure random tokens
│   ├── __init__.py
│   └── generator.py            # Secrets-based random strings across 4 distinct character sets
│
├── certificate_info/           # Remote SSL/TLS certificate inspector
│   ├── __init__.py
│   └── inspector.py            # TLS socket handshake, X.509 subject/issuer/SAN/validity extraction
│
├── whois_lookup/               # Domain WHOIS registration query
│   ├── __init__.py
│   └── lookup.py               # python-whois wrapper, registrar, dates, and nameserver parsing
│
├── ip_geolocation/             # IP address geolocation & network lookup
│   ├── __init__.py
│   └── lookup.py               # ip-api.com client with loopback/private IP detection
│
├── qr_tool/                    # QR code generation and decoding
│   ├── __init__.py
│   └── qr_handler.py           # qrcode image generator & pyzbar barcode reader with URL safety audit
│
└── username_checker/           # Multi-platform OSINT username availability checker
    ├── __init__.py
    └── checker.py              # GitHub, Reddit, and GitLab REST API availability scanner
```

---

## 3. CLI Dispatcher & Main Entry Point (`main.py`)

### Command Dispatch Architecture
`main.py` configures an `argparse.ArgumentParser` instance with 15 specialized subparsers. Each subparser maps its execution to a specific `cmd_<module>` handler using `.set_defaults(func=cmd_<module>)`.

```python
# Dispatch pattern in main.py
args = parser.parse_args()
if hasattr(args, "func"):
    args.func(args)
else:
    parser.print_help()
```

### Complete CLI Command Reference Table

| Subcommand | Positional Arguments | Option Flags | Description |
|:---|:---|:---|:---|
| `password` | `[password]` | `-g`, `--generate`<br>`-j`, `--json` | Audits password strength or generates strong passwords |
| `email` | `[email]` | `-j`, `--json` | Validates email syntax, disposable domains, and typos |
| `url` | `[url]` | `-f`, `--follow-redirects`<br>`-j`, `--json` | Scans URLs for phishing, suspicious TLDs, and redirects |
| `file` | `<file_action>` (`hash` \| `create-baseline` \| `verify`)<br>`<path>` | `-a`, `--algorithm` (`md5` \| `sha1` \| `sha256` \| `sha512`)<br>`-j`, `--json` | Calculates file hashes or generates/verifies directory integrity baselines |
| `2fa` | `<twofa_action>` (`generate-codes` \| `totp`)<br>`[secret]` | `-n`, `--count` (default: 10) | Generates backup codes or computes live RFC 6238 TOTP codes |
| `base64` | `<action>` (`encode` \| `decode`)<br>`[input]` | `-j`, `--json` | Encodes or decodes UTF-8 Base64 strings |
| `secret` | `<action>` (`scan`)<br>`[file]` | `-t`, `--text`<br>`-j`, `--json` | Scans text or files for leaked credentials and tokens |
| `jwt` | `<action>` (`decode`)<br>`[token]` | `-j`, `--json` | Inspects JWT headers, claims, and expiry without signature check |
| `uuid` | *(none)* | `-n`, `--count` (default: 1)<br>`-j`, `--json` | Generates cryptographically secure UUIDv4 identifiers |
| `random` | *(none)* | `-l`, `--length` (default: 32)<br>`-c`, `--charset` (`alphanumeric` \| `hex` \| `url-safe` \| `readable`)<br>`-j`, `--json` | Generates secure random strings from configured charsets |
| `cert` | `[domain]` | `-j`, `--json` | Fetches SSL/TLS X.509 certificate metadata via port 443 |
| `whois` | `[domain]` | `-j`, `--json` | Queries domain WHOIS registry for registrar and lifecycle dates |
| `ip` | `[ip]` | `-j`, `--json` | Performs IP geolocation and ISP/organization lookup |
| `qr` | `<qr_action>` (`generate` \| `decode`)<br>`[path_or_data]` | `-o`, `--output` (default: `qrcode.png`)<br>`-v`, `--validate-url`<br>`-j`, `--json` | Generates QR code PNGs or decodes images with optional URL audit |
| `username` | `[username]` | `-j`, `--json` | Checks username availability on GitHub, Reddit, and GitLab |

---

## 4. Module 1: Password Strength Auditor & Generator (`password/`)

### 4.1 Architecture & Submodules
The `password/` package provides comprehensive password strength auditing, combinatorial entropy calculation, brute-force estimation across 4 attacker models, Levenshtein-distance dictionary similarity analysis, Have I Been Pwned breach validation, and password/passphrase generation.

* [password/analyzer.py](file:///home/priya/Downloads/Security-Toolkit/password/analyzer.py): Extracts structural features, character metrics, and detects weak sequential/keyboard patterns.
* [password/scoring.py](file:///home/priya/Downloads/Security-Toolkit/password/scoring.py): Computes normalized 0–100 security score and generates tailored mitigation advice.
* [password/time_estimator.py](file:///home/priya/Downloads/Security-Toolkit/password/time_estimator.py): Computes permutation search spaces and cracking durations.
* [password/similarity.py](file:///home/priya/Downloads/Security-Toolkit/password/similarity.py): Implements dynamic programming Levenshtein distance against common password lists.
* [password/generator.py](file:///home/priya/Downloads/Security-Toolkit/password/generator.py): Generates high-entropy passwords and multi-word passphrases.
* [password/hibp_checker.py](file:///home/priya/Downloads/Security-Toolkit/password/hibp_checker.py): Queries the HIBP Pwned Passwords API using k-anonymity.
* [password/utils.py](file:///home/priya/Downloads/Security-Toolkit/password/utils.py): Provides the default baseline list of 25 common passwords.

### 4.2 Scoring Formula & Math

#### Entropy Model
Shannon-derived password entropy is calculated as:
```text
Entropy = Length * log2(Charset_Size)
```
Where `Length` is password length and `Charset_Size` is the active character pool size:
* Lowercase (`a-z`): +26
* Uppercase (`A-Z`): +26
* Digits (`0-9`): +10
* Symbols (`string.punctuation`): +32

#### Scoring Metric Allocation (0–100 Points)
1. **Length Factor (Max 30 pts):**
   * Length >= 12 characters: +30
   * Length >= 8 characters: +20
   * Length >= 6 characters: +10
   * Length < 6 characters: +(Length * 2)
2. **Character Variety (Max 25 pts):**
   * +6.25 points per character category present (lowercase, uppercase, digits, symbols).
3. **Entropy Factor (Max 25 pts):**
   * +min(Entropy / 4, 25).
4. **Weak Pattern Penalties:**
   * -5 points for each detected pattern: `sequential_chars` (e.g. `abc`, `123`), `repeated_chars` (e.g. `aaa`), `keyboard_pattern` (e.g. `qwerty`, `asdf`), `single_case`, `only_digits`, `only_letters`, `common_prefix` (`password`, `admin`, `user`, `test`, `123`).
5. **Dictionary Match Penalty:**
   * -30 points if exact match in top common passwords.

**Final Score Clamping:** `Score = max(0, min(100, Score))`.

#### Score Classification

| Score Range | Strength Level |
|:---|:---|
| 80.0 <= Score <= 100.0 | **Very Strong** |
| 60.0 <= Score < 80.0 | **Strong** |
| 40.0 <= Score < 60.0 | **Moderate** |
| 20.0 <= Score < 40.0 | **Weak** |
| 0.0 <= Score < 20.0 | **Very Weak** |

### 4.3 Brute-Force Cracking Estimation

Combinatorial search space for a password of length `L` over character set size `N`:
```text
Total Combinations = sum(N^n for n in 1..L)
Average Attempts Required = Total Combinations / 2
Estimated Time (seconds) = Average Attempts / Hash Rate (attempts/sec)
```

#### Attacker Hardware Profiles

| Profile Name | Hash Rate | Typical Hardware Target |
|:---|:---|:---|
| **Home PC** | 1,000 guesses/sec | Unoptimized single CPU core / web rate-limit |
| **Powerful PC** | 100,000 guesses/sec | Multi-threaded CPU hash evaluation |
| **GPU Cluster** | 1,000,000 guesses/sec | Dedicated GPU hash array (e.g., NTLM/MD5) |
| **Botnet / ASIC** | 10,000,000 guesses/sec | Distributed network or ASIC cracking cluster |

### 4.4 Have I Been Pwned (HIBP) k-Anonymity Integration
To verify if a password has been compromised in public data breaches without revealing the password:
1. The client computes the full SHA-1 hash of the password in uppercase hex: `SHA1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`.
2. The hash is split into a **5-character prefix** (`5BAA6`) and a **35-character suffix** (`1E4C9B93F3F0682250B6CF8331B7EE68FD8`).
3. An HTTP GET request is sent to `https://api.pwnedpasswords.com/range/5BAA6`.
4. The API returns a list of matching hash suffixes and their frequency counts.
5. The local client searches the response list for the suffix. If present, the exact breach count is reported. **The plain password or full hash never leaves the local machine.**

### 4.5 Levenshtein Distance Similarity
The function `find_similar_words(password, dictionary, threshold=2)` uses bottom-up dynamic programming:
```text
D(i, j) = min(
    D(i-1, j) + 1,       # Deletion
    D(i, j-1) + 1,       # Insertion
    D(i-1, j-1) + cost   # Substitution
)
```
With space optimization and early termination: words whose length delta exceeds the threshold (`abs(len(w1) - len(w2)) > threshold`) are skipped immediately before matrix computation.

### 4.6 JSON Output Schema (`password -j`)
```json
{
  "score": 85.0,
  "level": "Very Strong",
  "recommendations": [
    "Good job! Your password meets strong security practices."
  ],
  "time_to_crack": "14.2 years",
  "hibp_breached": false
}
```

---

## 5. Module 2: Email Validator & Sanitizer (`email_validator/`)

### 5.1 Overview & Responsibilities
The `email_validator/` package audits email addresses against RFC 5321 / 5322 constraints, flags disposable temporary mailbox providers, identifies high-risk administrative role accounts, and suggests typo corrections for major email providers.

* [email_validator/validator.py](file:///home/priya/Downloads/Security-Toolkit/email_validator/validator.py): Regex matching, length boundary evaluation, structural normalization, report formatter.
* [email_validator/disposable.py](file:///home/priya/Downloads/Security-Toolkit/email_validator/disposable.py): Disposable domain datasets, role prefix lists, common typo mapping dictionaries.

### 5.2 Validation Pipeline & Specifications
1. **Length Boundaries:**
   * Maximum Total Length: 254 characters (RFC 5321).
   * Maximum Local Part (username): 64 characters.
   * Maximum Domain Part: 253 characters.
2. **Grammar & Pattern:**
   ```regex
   ^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$
   ```
3. **Disposable Domain Interception:**
   Audits the domain against known disposable email services: `tempmail.com`, `temp-mail.org`, `guerrillamail.com`, `10minutemail.com`, `mailinator.com`, `throwaway.email`, `fakeinbox.com`, `trashmail.com`, `yopmail.com`, `maildrop.cc`, `tempail.com`, `getnada.com`, `sharklasers.com`, `guerrillamail.info`, `grr.la`, `guerrillamail.org`, `spam4.me`, `dispostable.com`, `mailnesia.com`, `tempinbox.com`, `mohmal.com`, `emailondeck.com`, `mintemail.com`, `inboxkitten.com`.
4. **Role-Based Address Identification:**
   Flags generic organizational mailboxes that do not belong to individual users: `admin`, `info`, `support`, `contact`, `help`, `sales`, `noreply`, `no-reply`, `mailer-daemon`, `postmaster`, `webmaster`, `root`.
5. **Typo Correction Engine:**
   Detects common top-level domain and mail host typos:
   * `gmail.con`, `gmail.cmo`, `gmial.com`, `gmai.com` → `gmail.com`
   * `yaho.com`, `yahooo.com`, `yahoocom` → `yahoo.com`
   * `outlok.com` → `outlook.com`
   * `hotmial.com`, `hotmal.com` → `hotmail.com`

### 5.3 Data Class: `ValidationResult`
```python
@dataclass
class ValidationResult:
    valid: bool
    email: str
    issues: List[str] = field(default_factory=list)
    suggestions: List[str] = field(default_factory=list)
    is_disposable: bool = False
    is_role_address: bool = False
    typo_correction: Optional[str] = None
```

### 5.4 JSON Output Schema (`email -j`)
```json
{
  "valid": true,
  "email": "admin@gmial.com",
  "issues": [],
  "suggestions": [
    "Did you mean: admin@gmail.com?",
    "Role address (admin@) - often shared/non-personal"
  ],
  "is_disposable": false,
  "is_role_address": true,
  "typo_correction": "admin@gmail.com"
}
```

---

## 6. Module 3: URL & Phishing Analyzer (`url_analyzer/`)

### 6.1 Overview & Responsibilities
The `url_analyzer/` module scans URLs for phishing indicators, malicious homograph / typosquatting attacks, suspicious top-level domains, embedded brand deception inside subdomains, and optionally traces HTTP redirect chains.

* [url_analyzer/analyzer.py](file:///home/priya/Downloads/Security-Toolkit/url_analyzer/analyzer.py): Main URL parsing, IDN punycode decoding, heuristic evaluation, redirect following, report formatting.

### 6.2 Phishing Detection Heuristics

1. **Protocol Sanitization:** Automatically prepends `https://` if no scheme is specified. Flags insecure plain `http://` connections.
2. **Internationalized Domain Names (IDN) & Punycode:** Uses `idna.decode()` to translate Punycode representations (`xn--...`) into Unicode to reveal homoglyph spoofing attempts.
3. **High-Risk Top-Level Domains (`SUSPICIOUS_TLDS`):**
   Flags TLDs frequently abused in automated malicious campaigns: `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.xyz`, `.top`, `.work`.
4. **Phishing Keyword Detection in Path & Query:**
   Scans the full URI path and query string for high-risk social engineering terms: `login`, `signin`, `verify`, `account`, `secure`, `update`, `confirm`, `banking`, `paypal`, `amazon`, `apple`, `microsoft`, `password`, `suspended`, `locked`, `urgent`, `action-required`, `click-here`.
5. **Brand Typosquatting Regex Matching:**
   Uses specialized regular expressions to catch visual substitutions:
   * `goog[1l]e` (targeting Google)
   * `paypa[1l]` (targeting PayPal)
   * `amaz[o0]n` (targeting Amazon)
   * `faceb[o0]ok` (targeting Facebook)
   * `micros[o0]ft` (targeting Microsoft)
   * `app[1l]e` (targeting Apple)
   * `netf[1l]ix` (targeting Netflix)
   * *Rule:* Only flags if the domain matches the typo pattern but is **not** the legitimate brand domain.
6. **Subdomain Brand Spoofing:**
   Detects deceptive architectures where a recognized brand appears in the subdomain while hosted on an unrelated root domain (e.g. `paypal.com.evil-portal.net`).
7. **HTTP Redirect Tracing:**
   When invoked with `-f` / `--follow-redirects`, initiates an HTTP GET request with `requests` (5-second timeout) to trace through 301/302/307 redirects and reveal the destination endpoint.

### 6.3 Data Class: `AnalysisResult`
```python
@dataclass
class AnalysisResult:
    url: str
    parsed: Optional[dict] = None
    safe: bool = True
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    final_url: str = ""
    uses_https: bool = False
    domain: str = ""
```

### 6.4 JSON Output Schema (`url -j`)
```json
{
  "url": "http://goog1e.com/login",
  "safe": false,
  "domain": "goog1e.com",
  "uses_https": false,
  "issues": [
    "Possible typosquatting of google"
  ],
  "warnings": [
    "URL uses HTTP (not secure)",
    "Contains 'login' - common in phishing URLs"
  ],
  "final_url": "http://goog1e.com/login"
}
```

---

## 7. Module 4: File Integrity & Manifest Verifier (`file_integrity/`)

### 7.1 Architecture & Submodules
The `file_integrity/` package provides cryptographically sound file hashing and directory-wide baseline snapshotting to detect unauthorized file tampering, additions, and deletions.

* [file_integrity/hasher.py](file:///home/priya/Downloads/Security-Toolkit/file_integrity/hasher.py): Chunked, low-memory file hashing engine supporting MD5, SHA-1, SHA-256, and SHA-512.
* [file_integrity/manifest.py](file:///home/priya/Downloads/Security-Toolkit/file_integrity/manifest.py): Recursive directory traversal, exclusion filtering, `manifest.json` generation and comparison.

### 7.2 Chunked File Hashing
To prevent memory exhaustion when processing gigabyte-scale binaries, `compute_file_hash` reads data in 64 KB chunks:
```python
CHUNK_SIZE = 65536  # 64 KB buffer
with open(filepath, "rb") as f:
    while chunk := f.read(CHUNK_SIZE):
        hasher.update(chunk)
```
* **Supported Algorithms:** `md5`, `sha1`, `sha256` (default), `sha512`.

### 7.3 Baseline Manifest Lifecycle
1. **Baseline Creation (`create-baseline`):**
   * Recursively discovers all files in the target directory using `pathlib.Path.rglob("*")`.
   * Automatically skips repository and build metadata: `.git`, `__pycache__`, `.gitignore`, and existing `manifest.json`.
   * Computes the cryptographic digest and file size in bytes for each file.
   * Serializes the baseline to `<directory>/manifest.json`.
2. **Verification (`verify`):**
   * Reads and parses `manifest.json`.
   * **Missing Files:** Files listed in the manifest that no longer exist on disk.
   * **Modified Files:** Files whose newly computed hash does not match the baseline hash.
   * **Added Files:** New files present on disk that were not recorded in the baseline.
   * **Matched Files:** Files whose hash and existence exactly match the baseline.

### 7.4 Manifest File Schema (`manifest.json`)
```json
{
  "algorithm": "sha256",
  "created": "2026-08-23T12:00:00.000000",
  "files": {
    "main.py": {
      "hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "size": 23078
    }
  }
}
```

### 7.5 JSON Output Schema (`file verify -j`)
```json
{
  "ok": false,
  "matched": ["main.py"],
  "changed": [
    {
      "path": "config.json",
      "expected": "a1b2c3...",
      "actual": "d4e5f6..."
    }
  ],
  "added": ["backdoor.py"],
  "missing": ["secrets.env"]
}
```

---

## 8. Module 5: Two-Factor Authentication — TOTP & Backup Codes (`twofa/`)

### 8.1 Overview & Submodules
The `twofa/` package implements Time-Based One-Time Password (TOTP) generation in strict compliance with RFC 6238 and disambiguated emergency backup code generation.

* [twofa/backup_codes.py](file:///home/priya/Downloads/Security-Toolkit/twofa/backup_codes.py): High-entropy backup code generator with visual disambiguation.
* [twofa/totp.py](file:///home/priya/Downloads/Security-Toolkit/twofa/totp.py): Dual-mode RFC 6238 TOTP engine (`pyotp` + pure Python HMAC-SHA1 fallback).

### 8.2 Disambiguated Backup Codes
* **Format:** `XXXX-XXXX` (8 characters partitioned by a central hyphen).
* **Alphabet:** `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (32 characters).
* **Visual Disambiguation:** Characters prone to OCR/human transcription errors (`0`, `O`, `1`, `I`, `L`) are strictly excluded.
* **Collision Resistance:** Generated codes are stored in a set to guarantee 100% uniqueness in batch output.

### 8.3 TOTP Engine & Pure Python Fallback (RFC 6238 / RFC 4226)
When `pyotp` is installed, TOTP codes are generated via `pyotp.TOTP(secret).now()`. When `pyotp` is not available, the module falls back to its built-in, zero-dependency HMAC-SHA1 implementation:

1. **Secret Normalization:** Strips whitespace, converts to uppercase, and applies Base32 padding (`=` up to multiple of 8).
2. **Time Step Counter:** Computes interval count: `T = int(time.time() // 30)`.
3. **HMAC-SHA1 Digest:** Packs `T` into an 8-byte big-endian integer:
   ```text
   HMAC = hmac.new(base32_decoded_key, struct.pack(">Q", T), hashlib.sha1).digest()
   ```
4. **Dynamic Truncation:**
   * Extracts offset from lowest 4 bits of the 20-byte digest: `offset = HMAC[19] & 0x0F`.
   * Extracts a 4-byte big-endian slice: `P = HMAC[offset : offset+4]`.
   * Clears the sign bit: `Binary = struct.unpack(">I", P)[0] & 0x7FFFFFFF`.
5. **Modulo Reduction & Formatting:**
   ```text
   Code = f"{(Binary % 1000000):06d}"
   ```
* **Error Safety:** Invalid Base32 secrets return `"Error"` (preventing false positive `000000` tokens).

---

## 9. Module 6: Base64 Encoder / Decoder (`base64_tool/`)

### 9.1 Overview & Submodules
The `base64_tool/` module provides reliable UTF-8 Base64 encoding, decoding, validation, and error trapping for obfuscated strings and payloads.

* [base64_tool/encoder.py](file:///home/priya/Downloads/Security-Toolkit/base64_tool/encoder.py): Encoders, decoders, padding normalizers, and formatting utilities.

### 9.2 Technical Details
* **Decoding Normalization:** Automatically strips surrounding whitespace, newlines, and trailing carriage returns before calling `base64.b64decode`.
* **UTF-8 Decoding Guarantee:** Successfully handles binary payload conversion to UTF-8 strings or captures `UnicodeDecodeError` / `binascii.Error` gracefully without terminating the CLI.

### 9.3 JSON Output Schema (`base64 encode/decode -j`)
```json
{
  "action": "decode",
  "input": "aGVsbG8=",
  "output": "hello",
  "error": null
}
```

---

## 10. Module 7: Secret & API Key Leak Detector (`secret_detector/`)

### 10.1 Overview & Submodules
The `secret_detector/` module scans text streams, source code files, configuration files, and `stdin` to detect leaked high-privilege credentials, API keys, private certificates, and tokens.

* [secret_detector/patterns.py](file:///home/priya/Downloads/Security-Toolkit/secret_detector/patterns.py): Compiled regular expression catalog for known provider signatures.
* [secret_detector/detector.py](file:///home/priya/Downloads/Security-Toolkit/secret_detector/detector.py): Multiline scanning engine, match extraction, snippet redactor, and reporter.

### 10.2 Supported Secret Signature Catalog

| Provider / Identifier | Signature Pattern Regex | Description |
|:---|:---|:---|
| **AWS Access Key ID** | `AKIA[0-9A-Z]{16}` | AWS IAM User / Root API Access Key |
| **AWS Secret Access Key** | `aws_secret_access_key\s*=\s*['"]?([A-Za-z0-9/+=]{40})` | 40-character AWS Secret Key parameter |
| **GitHub Personal Access Token** | `ghp_[A-Za-z0-9]{36}` | GitHub Classic Personal Access Token |
| **GitHub OAuth Token** | `gho_[A-Za-z0-9]{36}` | GitHub OAuth App Access Token |
| **Slack Token** | `xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*` | Slack Bot, User, or App API Token |
| **Stripe Secret Key** | `sk_live_[0-9a-zA-Z]{24,}` | Stripe Live Secret Key |
| **Stripe Publishable Key** | `pk_live_[0-9a-zA-Z]{24,}` | Stripe Live Publishable Key |
| **Generic API Key** | `(api_key\|apikey)\s*[:=]\s*['"]?([a-zA-Z0-9_\-]{20,})` | Generic API Key assignment in code/config |
| **Bearer Token** | `bearer\s+([a-zA-Z0-9_\-\.]{20,})` | Authorization Header Bearer Token |
| **JSON Web Token (JWT)** | `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}` | Compact RFC 7519 JWT String |
| **RSA/EC/DSA Private Key** | `-----BEGIN (?:RSA \|EC \|DSA )?PRIVATE KEY-----` | PKCS#1 / PKCS#8 Unencrypted Private Key |
| **Password in Config** | `(password\|passwd\|pwd)\s*[:=]\s*['"]([^'"]{8,})['"]` | Hardcoded password in configuration |
| **Secret in Config** | `(secret)\s*[:=]\s*['"]([^'"]{8,})['"]` | Hardcoded secret parameter in config |

### 10.3 Snippet Redaction & Masking
To prevent re-exposing sensitive credentials in terminal logs or reports, `_mask_secret(snippet, show_chars=4)` truncates the credential by preserving only the first 4 and last 4 characters:
```text
"ghp_1234567890abcdef1234567890abcdef" -> "ghp_...cdef"
```

### 10.4 JSON Output Schema (`secret scan -j`)
```json
{
  "found": true,
  "count": 1,
  "secrets": [
    {
      "type": "github_token",
      "description": "GitHub Personal Access Token",
      "snippet": "ghp_...cdef",
      "line": 42
    }
  ]
}
```

---

## 11. Module 8: JWT Inspector & Claims Decoder (`jwt_decoder/`)

### 11.1 Overview & Submodules
The `jwt_decoder/` module performs zero-dependency offline decoding, header parsing, payload extraction, and expiration time auditing on RFC 7519 JSON Web Tokens.

* [jwt_decoder/decoder.py](file:///home/priya/Downloads/Security-Toolkit/jwt_decoder/decoder.py): Base64URL segment parser, JSON serializer, expiration evaluator.

### 11.2 Decoding Algorithm & Expiration Check
1. **Segment Splitting:** The JWT string is split by the `.` delimiter into three segments: `Header`, `Payload`, and `Signature`.
2. **Base64URL Normalization:** Replaces `-` with `+`, `_` with `/`, and computes necessary `=` padding (`len % 4`).
3. **JSON Deserialization:** Decodes UTF-8 strings and parses JSON objects for both Header and Payload.
4. **Temporal Expiration Validation:**
   If the `exp` (Expiration Time) claim is present in the payload, evaluates:
   ```python
   is_expired = time.time() > float(payload["exp"])
   ```
   Formats the expiration timestamp into an ISO-formatted UTC datetime string.
5. **Security Notice:** The tool explicitly notes that signatures are **not** verified locally and serves as an inspection utility.

### 11.3 JSON Output Schema (`jwt decode -j`)
```json
{
  "valid": true,
  "header": {
    "alg": "HS256",
    "typ": "JWT"
  },
  "payload": {
    "sub": "1234567890",
    "name": "Alice",
    "exp": 1771829400
  },
  "expired": false,
  "expires_at": 1771829400.0,
  "error": null
}
```

---

## 12. Module 9: UUID Generator (`uuid_gen/`)

### 12.1 Overview & Submodules
The `uuid_gen/` package provides standard RFC 4122 Version 4 (random) Universally Unique Identifier generation.

* [uuid_gen/generator.py](file:///home/priya/Downloads/Security-Toolkit/uuid_gen/generator.py): Batch generation and bounded parameter enforcement.

### 12.2 Technical Details
* **Implementation:** Leverages Python's standard `uuid.uuid4()`, which utilizes OS cryptographic randomness (`os.urandom`).
* **Bound Limits:** Requested count is clamped to the range `[1, 100]` to prevent resource starvation.

### 12.3 JSON Output Schema (`uuid -n 2 -j`)
```json
{
  "uuids": [
    "c8a1b2c3-d4e5-4f6a-8b9c-0d1e2f3a4b5c",
    "f9e8d7c6-b5a4-4f3e-2d1c-0b9a8f7e6d5c"
  ],
  "count": 2
}
```

---

## 13. Module 10: Cryptographic Random String Generator (`random_gen/`)

### 13.1 Overview & Submodules
The `random_gen/` package generates cryptographically secure, high-entropy tokens and secrets using the Python `secrets` module (backed by `os.urandom()`).

* [random_gen/generator.py](file:///home/priya/Downloads/Security-Toolkit/random_gen/generator.py): Charset mappings, generator core, and formatting reports.

### 13.2 Character Set Configurations

| Charset Name | Character Pool | Purpose |
|:---|:---|:---|
| `alphanumeric` (default) | `a-z`, `A-Z`, `0-9` | Standard API tokens, session IDs, temporary passwords |
| `hex` | `0-9`, `A-F` | Cryptographic nonces, secret seeds, hash stubs |
| `url-safe` | `a-z`, `A-Z`, `0-9`, `-`, `_` | URL query parameters, OAuth state parameters, PKCE tokens |
| `readable` | Excludes `0`, `O`, `1`, `l`, `I` | Human-transcribed activation codes and PINs |

* **Length Constraints:** The generated token length is clamped to `[1, 1024]` characters.

### 13.3 JSON Output Schema (`random -l 16 -c hex -j`)
```json
{
  "length": 16,
  "charset": "hex",
  "result": "4A7F9D2E1B8C035E"
}
```

---

## 14. Module 11: SSL/TLS Certificate Inspector (`certificate_info/`)

### 14.1 Overview & Submodules
The `certificate_info/` module establishes an active TLS handshake with a remote host over port 443, extracts the peer X.509 certificate, parses subject/issuer distinguished names, Subject Alternative Names (SAN), and audits certificate validity windows.

* [certificate_info/inspector.py](file:///home/priya/Downloads/Security-Toolkit/certificate_info/inspector.py): Socket initialization, TLS context wrapping, X.509 attribute parser.

### 14.2 Technical Flow
1. **Host & Port Normalization:** Strips any leading `https://`, `http://`, or path components. Defaults to TCP port 443.
2. **TLS Connection:**
   * Creates a TCP stream via `socket.create_connection((domain, port), timeout=5.0)`.
   * Wraps the socket with `ssl.create_default_context().wrap_socket(sock, server_hostname=domain)`.
3. **X.509 Extraction:**
   * Retrieves certificate dictionary via `ssock.getpeercert()`.
   * Unpacks nested tuple arrays for `subject` and `issuer` (e.g. `CN`, `O`, `OU`, `C`).
   * Extracts Subject Alternative Names (`subjectAltName` DNS records).
   * Extracts validity dates (`notBefore`, `notAfter`), serial number, and version.

### 14.3 JSON Output Schema (`cert example.com -j`)
```json
{
  "domain": "example.com",
  "success": true,
  "error": null,
  "subject": {
    "commonName": "example.com"
  },
  "issuer": {
    "countryName": "US",
    "organizationName": "DigiCert Inc",
    "commonName": "DigiCert Global G2 TLS RSA SHA256 2020 CA1"
  },
  "not_before": "Jan 15 00:00:00 2026 GMT",
  "not_after": "Jan 15 23:59:59 2027 GMT",
  "san_list": [
    "example.com",
    "www.example.com"
  ]
}
```

---

## 15. Module 12: Domain WHOIS Lookup (`whois_lookup/`)

### 15.1 Overview & Submodules
The `whois_lookup/` module queries public domain registration authorities to retrieve registrar metadata, creation dates, expiration dates, update timestamps, and authoritative nameservers.

* [whois_lookup/lookup.py](file:///home/priya/Downloads/Security-Toolkit/whois_lookup/lookup.py): `python-whois` library integration, datetime normalizer, and nameserver array trimmer.

### 15.2 Normalization Rules
* **Date Normalization:** Dates returned as lists (common for multiple update records) are extracted to their primary scalar value and formatted as `%Y-%m-%d %H:%M:%S`.
* **Nameserver Deduplication:** Nameserver entries are lowercased, stripped, deduplicated, and limited to the top 10 authoritative servers.

### 15.3 JSON Output Schema (`whois example.com -j`)
```json
{
  "domain": "example.com",
  "success": true,
  "error": null,
  "registrar": "RESERVED-Internet Assigned Numbers Authority",
  "creation_date": "1995-08-14 04:00:00",
  "expiration_date": "2027-08-13 04:00:00",
  "updated_date": "2026-08-14 07:01:00",
  "name_servers": [
    "a.iana-servers.net",
    "b.iana-servers.net"
  ]
}
```

---

## 16. Module 13: IP Geolocation & Network Intelligence (`ip_geolocation/`)

### 16.1 Overview & Submodules
The `ip_geolocation/` module queries IP network intelligence endpoints to determine geographic coordinates, country, region, city, ISP, Autonomous System / Organization, and local timezone.

* [ip_geolocation/lookup.py](file:///home/priya/Downloads/Security-Toolkit/ip_geolocation/lookup.py): REST client for IP intelligence with special-casing for loopback and private networks.

### 16.2 Loopback & Private IP Handling
Before issuing external HTTP requests, IP addresses are audited for private/loopback status:
* Matches `127.0.0.1`, `::1`, `localhost`.
* Returns an immediate simulated result (`Country: Local`, `City: Loopback`, `ISP: Localhost`) without network round-trips.

### 16.3 Remote Intelligence API
* **Endpoint:** `http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,lat,lon,timezone,query`
* **Timeout:** 5.0 seconds.
* **Rate Limits:** Up to 45 requests per minute from unauthenticated endpoints.

### 16.4 JSON Output Schema (`ip 8.8.8.8 -j`)
```json
{
  "ip": "8.8.8.8",
  "success": true,
  "error": null,
  "country": "United States",
  "region": "California",
  "city": "Mountain View",
  "isp": "Google LLC",
  "org": "Google LLC",
  "lat": 37.4056,
  "lon": -122.0775,
  "timezone": "America/Los_Angeles"
}
```

---

## 17. Module 14: QR Code Generator & Decoder with URL Safety (`qr_tool/`)

### 17.1 Overview & Submodules
The `qr_tool/` module provides two-way QR code processing: rendering high-contrast PNG images and decoding barcodes from image files with integrated URL security analysis.

* [qr_tool/qr_handler.py](file:///home/priya/Downloads/Security-Toolkit/qr_tool/qr_handler.py): `qrcode` image generator and `pyzbar` barcode reader integration with URL analyzer hooks.

### 17.2 QR Generation Workflow
* Uses `qrcode.QRCode(version=1, box_size=10, border=2)` with `error_correction=ERROR_CORRECT_M`.
* Dynamically creates missing parent directories before saving image buffers to disk.

### 17.3 QR Decoding & Safety Pipeline
1. Loads target image using `PIL.Image.open()`.
2. Decodes barcode matrices using `pyzbar.pyzbar.decode(image)`.
3. Unpacks UTF-8 payload strings from decoded byte segments.
4. **URL Safety Inspection:** If `-v` / `--validate-url` is supplied and payload starts with `http://` or `https://`, automatically invokes `url_analyzer.analyze_url()` and attaches phishing / typosquatting risk indicators directly into the decode report.

### 17.4 JSON Output Schema (`qr decode qr.png -j`)
```json
{
  "success": true,
  "data": [
    "https://example.com"
  ],
  "error": null,
  "url_safe": true
}
```

---

## 18. Module 15: Social & Developer Username Checker (`username_checker/`)

### 18.1 Overview & Submodules
The `username_checker/` module conducts OSINT username availability checks across developer and social platforms without requiring private API tokens.

* [username_checker/checker.py](file:///home/priya/Downloads/Security-Toolkit/username_checker/checker.py): Input validator, concurrent HTTP request engine, and response code evaluator.

### 18.2 Platform Inspection Strategies

| Platform | Verification Endpoint | Availability Condition |
|:---|:---|:---|
| **GitHub** | `https://api.github.com/users/{username}` | HTTP Status `404` → Available |
| **Reddit** | `https://www.reddit.com/user/{username}/about.json` | HTTP Status `404` → Available |
| **GitLab** | `https://gitlab.com/api/v4/users?username={username}` | HTTP Status `200` + Empty JSON Array `[]` → Available |

* **Input Sanitization:** Usernames are validated against `^[a-zA-Z0-9_-]+$` before network calls are dispatched.

### 18.3 JSON Output Schema (`username myuser -j`)
```json
{
  "username": "myuser",
  "success": true,
  "error": null,
  "results": [
    {
      "platform": "GitHub",
      "available": false,
      "error": null
    },
    {
      "platform": "Reddit",
      "available": false,
      "error": null
    },
    {
      "platform": "GitLab",
      "available": false,
      "error": null
    }
  ]
}
```

---

## 19. Verification Suite & Automated Testing (`run_tests.py`)

### 19.1 Test Runner Architecture
The test suite in [run_tests.py](file:///home/priya/Downloads/Security-Toolkit/run_tests.py) acts as an end-to-end integration harness, invoking CLI subcommands in subprocesses via `sys.executable` and verifying outputs, exit codes, and file lifecycles.

### 19.2 Complete 36-Test Catalog

```
============================================================
Security Toolkit - Full Test Suite (36 Tests)
============================================================
 [1]  Password strength audit (human format)
 [2]  Password generator (-g flag)
 [3]  Password JSON output format (-j flag)
 [4]  Email validator (valid address)
 [5]  Email validator (invalid syntax JSON)
 [6]  URL analyzer (clean HTTPS URL)
 [7]  URL analyzer (typosquatting detection JSON)
 [8]  File hashing default (SHA-256)
 [9]  File hashing custom algorithm (MD5)
[10]  2FA backup codes generator (-n 3)
[11]  2FA live TOTP code calculation
[12]  Base64 string encode
[13]  Base64 string decode
[14]  Base64 invalid input error handling JSON
[15]  Secret detector file scan
[16]  Secret detector JSON output
[17]  Secret detector nonexistent file error handling
[18]  JWT decoder standard claims
[19]  JWT decoder invalid token JSON
[20]  UUID generator standard batch (-n 2)
[21]  UUID generator JSON output (-n 3 -j)
[22]  Random string generator hex charset (-c hex)
[23]  Random string generator url-safe JSON (-c url-safe -j)
[24]  SSL/TLS certificate inspector
[25]  SSL/TLS certificate inspector JSON
[26]  Domain WHOIS lookup
[27]  Domain WHOIS lookup JSON
[28]  IP geolocation lookup
[29]  IP loopback / localhost JSON
[30]  Username availability checker
[31]  Username availability checker JSON
[32]  File integrity directory baseline creation
[33]  File integrity directory verification against baseline
[34]  QR code generation to file
[35]  QR code image decode
[36]  File hash nonexistent target (assert exit code 1)
============================================================
```

### 19.3 Running Tests
```bash
# Using uv (isolated virtual environment)
uv run python run_tests.py

# Using direct python environment
python run_tests.py
```

---

## 20. Dependency & Environment Management (`uv`, `pip`)

### 20.1 Dependency Specification (`pyproject.toml`)
```toml
[project]
name = "security-toolkit"
version = "0.1.0"
description = "Security Toolkit - CLI for password, email, URL, file integrity, 2FA, and more"
readme = "README.md"
requires-python = ">=3.9"
dependencies = [
    "requests>=2.28.0",      # HTTP client for HIBP, redirects, IP geo, username checks
    "idna>=3.0",              # Internationalized Domain Names & punycode decoding
    "pyotp>=2.8.0",           # RFC 6238 TOTP computation
    "python-whois>=0.9.0",    # WHOIS registry queries
    "qrcode[pil]>=7.0",       # QR code image rendering with Pillow
    "pyzbar>=0.1.9",          # Barcode & QR matrix decoding
]
```

### 20.2 Isolated Setup Workflows

#### Using `uv` (Fastest, Completely Isolated)
```bash
# 1. Synchronize and create local isolated .venv
uv sync

# 2. Execute any toolkit command
uv run python main.py <module> [options]

# 3. Run the automated test suite
uv run python run_tests.py
```

#### Using Standard `pip` and `venv`
```bash
# 1. Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Execute toolkit commands
python main.py <module> [options]
```

---

## 21. Developer Guide: Adding New Security Tools

The Security Toolkit is designed to be easily extensible. Follow this step-by-step checklist to add a new security tool (e.g. `port_scanner`):

### Step 1: Create the Module Package
Create a new directory `port_scanner/` with `__init__.py` and your core logic file `scanner.py`:
```python
# port_scanner/scanner.py
from dataclasses import dataclass
from typing import List

@dataclass
class ScanResult:
    target: str
    open_ports: List[int]

def scan_target(target: str) -> ScanResult:
    # Tool logic here
    return ScanResult(target=target, open_ports=[80, 443])

def format_scan_report(result: ScanResult) -> str:
    return f"Scan for {result.target}: Open ports {result.open_ports}"
```

### Step 2: Expose Public API in `__init__.py`
```python
# port_scanner/__init__.py
from .scanner import scan_target, format_scan_report

__all__ = ["scan_target", "format_scan_report"]
```

### Step 3: Register Command Handler in `main.py`
Add the command function:
```python
def cmd_port_scan(args):
    """Port scanner tool."""
    from port_scanner import scan_target, format_scan_report
    target = args.target or input("Enter target host: ").strip()
    result = scan_target(target)
    if args.json:
        import json
        print(json.dumps({"target": result.target, "open_ports": result.open_ports}, indent=2))
        return
    print(format_scan_report(result))
```

### Step 4: Add Subparser Definition in `main.py:main()`
```python
p_scan = subparsers.add_parser("portscan", help="TCP port scanner")
p_scan.add_argument("target", nargs="?", help="Target host or IP")
p_scan.add_argument("-j", "--json", action="store_true", help="JSON output")
p_scan.set_defaults(func=cmd_port_scan)
```

### Step 5: Add Regression Tests in `run_tests.py`
Add test tuples to the `TESTS` array in [run_tests.py](file:///home/priya/Downloads/Security-Toolkit/run_tests.py):
```python
(["portscan", "127.0.0.1"], "Port scanner"),
(["portscan", "127.0.0.1", "-j"], "Port scanner JSON"),
```

---
*Security Toolkit — Technical Documentation & Architecture Reference.*
