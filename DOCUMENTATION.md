# Security Toolkit — Technical Documentation

In-depth technical documentation: implementation details, algorithms, code structure, and every feature of the Security Toolkit.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [CLI and Main Entry Point](#2-cli-and-main-entry-point)
3. [Password Module](#3-password-module)
4. [Email Validator Module](#4-email-validator-module)
5. [URL Analyzer Module](#5-url-analyzer-module)
6. [File Integrity Module](#6-file-integrity-module)
7. [2FA Module](#7-2fa-module)
8. [Base64 Module](#8-base64-module)
9. [Secret Detector Module](#9-secret-detector-module)
10. [JWT Decoder Module](#10-jwt-decoder-module)
11. [UUID and Random Modules](#11-uuid-and-random-modules)
12. [Certificate Info Module](#12-certificate-info-module)
13. [WHOIS Lookup Module](#13-whois-lookup-module)
14. [IP Geolocation Module](#14-ip-geolocation-module)
15. [QR Tool Module](#15-qr-tool-module)
16. [Username Checker Module](#16-username-checker-module)
17. [Test Suite](#17-test-suite)
18. [Dependencies and Configuration](#18-dependencies-and-configuration)

---

## 1. Architecture Overview

### Design Principles

- **Modular:** Each tool is a separate Python package under the project root.
- **Lazy imports:** Modules are imported only when their command is invoked (reduces startup time).
- **Unified CLI:** Single entry point (`main.py`) with argparse subparsers.
- **Graceful degradation:** Optional dependencies (requests, pyotp, etc.) are tried at runtime; tools work without them with reduced functionality.

### Project Layout

```
password_cracker/
├── main.py                 # argparse setup, cmd_* handlers, dispatch
├── run_tests.py            # subprocess-based test runner
├── pyproject.toml          # uv: name, version, dependencies
├── requirements.txt       # pip: same dependencies
├── .python-version         # 3.9 (for uv)
│
├── password/               # 7 files: analyzer, scoring, time_estimator, similarity, generator, hibp_checker, utils
├── email_validator/        # 3 files: validator, disposable, __init__
├── url_analyzer/           # 2 files: analyzer, __init__
├── file_integrity/         # 3 files: hasher, manifest, __init__
├── twofa/                  # 3 files: backup_codes, totp, __init__
├── base64_tool/            # 2 files: encoder, __init__
├── secret_detector/        # 3 files: patterns, detector, __init__
├── jwt_decoder/            # 2 files: decoder, __init__
├── uuid_gen/               # 2 files: generator, __init__
├── random_gen/             # 2 files: generator, __init__
├── certificate_info/       # 2 files: inspector, __init__
├── whois_lookup/           # 2 files: lookup, __init__
├── ip_geolocation/         # 2 files: lookup, __init__
├── qr_tool/                # 2 files: qr_handler, __init__
└── username_checker/       # 2 files: checker, __init__
```

### Error Handling and Exit Codes

| Scenario | Behavior |
|----------|----------|
| Success | Exit code 0 |
| File not found (hash, create-baseline, verify) | `sys.exit(1)` |
| Manifest not found | `sys.exit(1)` |
| QR generate failure | `sys.exit(1)` |
| Secret scan file error | `sys.exit(1)` |
| User input missing | Prompts for input; if still empty, returns without exit |

---

## 2. CLI and Main Entry Point

### File: `main.py`

**Responsibilities:**

- Define argparse parser with subparsers for each module.
- Map each subparser to a `cmd_*` function.
- Handle `-j`/`--json` for JSON output where supported.
- Lazy-import modules inside `cmd_*` to avoid loading unused code.

### Argument Structure

```python
parser = argparse.ArgumentParser(...)
subparsers = parser.add_subparsers(dest="module", required=True)

# Each module gets a subparser, e.g.:
p_password = subparsers.add_parser("password", ...)
p_password.add_argument("password", nargs="?")
p_password.add_argument("-g", "--generate", action="store_true")
p_password.add_argument("-j", "--json", action="store_true")
p_password.set_defaults(func=cmd_password)
```

### Command Flow

1. `parser.parse_args()` → `args`
2. `args.func(args)` → calls the appropriate `cmd_*`
3. Each `cmd_*` gets input (args or prompt), calls module functions, formats output (text or JSON).

### Complete Subparser Definitions

| Module | Arguments | Notes |
|--------|-----------|-------|
| password | `password` (nargs=?), `-g`, `-j` | Prompts if password empty |
| email | `email` (nargs=?), `-j` | |
| url | `url` (nargs=?), `-f` (follow-redirects), `-j` | |
| file | `file_action` (hash\|create-baseline\|verify), `path`, `-a` (algorithm), `-j` | |
| 2fa | `twofa_action` (generate-codes\|totp), `secret` (nargs=?), `-n` (count) | |
| base64 | `action` (encode\|decode), `input` (nargs=?), `-j` | |
| secret | `action` (scan), `file` (nargs=?), `-t` (text), `-j` | Accepts stdin |
| jwt | `action` (decode), `token` (nargs=?), `-j` | |
| uuid | `-n` (count), `-j` | |
| random | `-l` (length), `-c` (charset), `-j` | |
| cert | `domain` (nargs=?), `-j` | |
| whois | `domain` (nargs=?), `-j` | |
| ip | `ip` (nargs=?), `-j` | |
| qr | `qr_action` (generate\|decode), `path_or_data` (nargs=?), `-o`, `-v` (validate-url), `-j` | |
| username | `username` (nargs=?), `-j` | |

---

## 3. Password Module

### Overview

The password module scores passwords (0–100), estimates crack time, checks HIBP, and generates strong passwords. It uses five submodules: analyzer, scoring, time_estimator, similarity, generator, plus hibp_checker and utils.

### File: `password/analyzer.py`

**Purpose:** Extract password characteristics used for scoring.

#### Functions

| Function | Signature | Returns | Purpose |
|----------|-----------|---------|---------|
| `analyze_password` | `(password: str) -> Dict` | Dict with length, has_lowercase, has_uppercase, has_digits, has_special, character_variety, common_patterns, entropy, unique_chars | Analyze password characteristics |
| `check_dictionary_match` | `(password: str, dictionary: List[str]) -> Tuple[bool, int]` | (found, position) | Check if password is in common list |

#### Internal Helpers

| Function | Purpose |
|----------|---------|
| `_count_character_types` | Count how many of {lowercase, uppercase, digits, symbols} are present (0–4) |
| `_detect_weak_patterns` | Returns list of pattern names: sequential_chars, repeated_chars, keyboard_pattern, single_case, only_digits, only_letters, common_prefix |
| `_has_sequential_chars` | Checks for 3+ char sequences in: abc...z, 0-9, qwertyuiop, asdfghjkl, zxcvbnm |
| `_has_repeated_chars` | True if any 3 consecutive identical chars |
| `_has_keyboard_pattern` | True if 3+ chars from same keyboard row (qwertyuiop, asdfghjkl, zxcvbnm, 1234567890) |
| `_calculate_entropy` | `len(password) * log2(charset_size)` where charset_size = 26+26+10+32 based on types used |

#### Weak Prefixes Checked

`["password", "admin", "user", "test", "123"]`

### File: `password/scoring.py`

**Purpose:** Convert analysis into a 0–100 score and recommendations.

#### Scoring Formula

| Factor | Points |
|--------|--------|
| Length ≥ 12 | 30 |
| Length ≥ 8 | 20 |
| Length ≥ 6 | 10 |
| Else | length × 2 |
| Character variety | +6.25 per type (max 25) |
| Entropy | +entropy/4, capped at 25 |
| Weak patterns | −5 each |
| In common list | −30 |

**Final score:** `max(0, min(100, score))`

#### Level Mapping

| Score | Level |
|-------|-------|
| ≥ 80 | Very Strong |
| ≥ 60 | Strong |
| ≥ 40 | Moderate |
| ≥ 20 | Weak |
| < 20 | Very Weak |

#### Functions

| Function | Purpose |
|----------|---------|
| `calculate_security_score` | Main scoring; returns dict with score, level, recommendations, analysis |
| `_get_level` | Map score to level string |
| `_get_recommendations` | Generate recommendations from analysis |
| `format_report` | Format result as readable text |

### File: `password/time_estimator.py`

**Purpose:** Estimate brute-force crack time.

#### Algorithm

1. Compute charset size from character types (26+26+10+32).
2. Total combinations = Σ(charset_size^n) for n = 1 to len(password).
3. Average attempts = total / 2.
4. Time = average_attempts / attempts_per_second (default 1M/sec).

#### Scenarios

| Attacker | Attempts/sec | Multiplier |
|----------|--------------|------------|
| Home PC | 1,000 | ×1000 |
| Powerful PC | 100,000 | ×10 |
| GPU cluster | 1,000,000 | ×1 |
| Botnet | 10,000,000 | ÷10 |

#### Time Formatting

- < 1 sec: "Less than a second"
- < 60 sec: "X.X seconds"
- < 3600 sec: "X.X minutes"
- < 86400 sec: "X.X hours"
- < 31536000 sec: "X.X days"
- ≥ 31536000 sec: "X.X years"

### File: `password/similarity.py`

**Purpose:** Find dictionary words within edit distance of the password.

#### Algorithm

- **Levenshtein distance:** Dynamic programming; O(m×n) where m, n are string lengths.
- **find_similar_words:** For each dictionary word, skip if length diff > threshold; compute distance; return up to 5 words with distance ≤ threshold (default 2).

### File: `password/generator.py`

**Purpose:** Generate strong passwords and passphrases.

#### `generate_password(length=16)`

- Charset: letters + digits + "!@#$%^&*", excluding 0, O, 1, l, I.
- Ensures at least one of each: lowercase, uppercase, digit, symbol.
- Uses `random.choice` (not `secrets`).
- Shuffles and truncates to length.

#### `generate_passphrase(word_count=4)`

- Word list: apple, banana, cherry, dragon, eagle, forest, garden, hammer, island, jungle, knight, lemon, mountain, ocean, planet, queen, river, sunset, tiger, valley, water, yellow, alpha, bravo.
- Picks `min(word_count, len(words))` random words.
- Joins with hyphens, capitalized.

### File: `password/hibp_checker.py`

**Purpose:** Check if password appears in Have I Been Pwned breaches.

#### Algorithm (k-anonymity)

1. SHA1(password) → full_hash (uppercase hex).
2. Prefix = first 5 chars, suffix = rest.
3. GET `https://api.pwnedpasswords.com/range/{prefix}`.
4. Response: lines of `suffix:count`.
5. Match suffix locally; if found, return (True, count).

**Privacy:** Full password never sent. Only hash prefix (5 chars) is shared.

#### Constants

- `HIBP_API = "https://api.pwnedpasswords.com/range/"`
- `HAS_REQUESTS`: True if `requests` import succeeds.

### File: `password/utils.py`

**Purpose:** Load common password list for dictionary and similarity checks.

#### `load_dictionary() -> list`

Returns 25 common passwords: 123456, password, 123456789, 12345678, 12345, qwerty, abc123, 111111, admin, letmein, welcome, monkey, dragon, master, sunshine, princess, football, iloveyou, hello, shadow, password1, qwerty123, admin123, test123, trustno1.

---

## 4. Email Validator Module

### File: `email_validator/validator.py`

**Purpose:** Validate email format and flag issues.

#### Constants

- `EMAIL_PATTERN`: `^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`
- `MAX_LOCAL = 64`, `MAX_DOMAIN = 253`, `MAX_TOTAL = 254`

#### Data Class: `ValidationResult`

| Field | Type | Description |
|-------|------|-------------|
| valid | bool | Format valid |
| email | str | Input email (normalized) |
| issues | List[str] | List of issues |
| suggestions | List[str] | Suggestions |
| is_disposable | bool | Disposable domain |
| is_role_address | bool | Role address (admin@, etc.) |
| typo_correction | str | Corrected email if typo |

#### Checks Performed

1. Empty, length > 254
2. Missing @, invalid format (not exactly 2 parts)
3. Local/domain length limits
4. Regex format
5. Typo in domain (COMMON_TYPOS)
6. Disposable domain (DISPOSABLE_DOMAINS)
7. Role address (ROLE_PREFIXES)

### File: `email_validator/disposable.py`

**Constants:**

- **DISPOSABLE_DOMAINS:** tempmail.com, temp-mail.org, guerrillamail.com, 10minutemail.com, mailinator.com, throwaway.email, fakeinbox.com, trashmail.com, yopmail.com, maildrop.cc, tempail.com, getnada.com, sharklasers.com, guerrillamail.info, grr.la, guerrillamail.org, spam4.me, dispostable.com, mailnesia.com, tempinbox.com, mohmal.com, emailondeck.com, mintemail.com, inboxkitten.com
- **ROLE_PREFIXES:** admin, info, support, contact, help, sales, noreply, no-reply, mailer-daemon, postmaster, webmaster, root
- **COMMON_TYPOS:** gmail.con→gmail.com, gmail.cmo→gmail.com, gmial.com→gmail.com, gmai.com→gmail.com, yaho.com→yahoo.com, yahooo.com→yahoo.com, yahoocom→yahoo.com, outlok.com→outlook.com, hotmial.com→hotmail.com, hotmal.com→hotmail.com

---

## 5. URL Analyzer Module

### File: `url_analyzer/analyzer.py`

**Purpose:** Analyze URLs for phishing and safety indicators.

#### Constants

- **PHISHING_KEYWORDS:** login, signin, verify, account, secure, update, confirm, banking, paypal, amazon, apple, microsoft, password, suspended, locked, urgent, action-required, click-here
- **SUSPICIOUS_TLDS:** .tk, .ml, .ga, .cf, .gq, .xyz, .top, .work
- **TYPOSQUAT_PATTERNS:** (regex, brand) — goog[1l]e→google, paypa[1l]→paypal, amaz[o0]n→amazon, faceb[o0]ok→facebook, micros[o0]ft→microsoft, app[1l]e→apple, netf[1l]ix→netflix

#### Data Class: `AnalysisResult`

| Field | Type |
|-------|------|
| url | str |
| parsed | Optional[dict] |
| safe | bool |
| issues | List[str] |
| warnings | List[str] |
| final_url | str |
| uses_https | bool |
| domain | str |

#### Checks Performed

1. Add https:// if no scheme
2. Parse with `urllib.parse.urlparse`
3. Decode punycode (idna) if available
4. HTTPS check
5. Suspicious TLD check
6. Phishing keywords in path/query
7. Typosquatting (flag if domain matches typo pattern but not exact brand)
8. Subdomain trick (e.g. paypal.evil.com — brand in subdomain, not root)
9. Follow redirects if `follow_redirects=True` (requests.get)

---

## 6. File Integrity Module

### File: `file_integrity/hasher.py`

**Purpose:** Compute file hashes.

#### Constants

- `SUPPORTED_ALGORITHMS = ("md5", "sha1", "sha256", "sha512")`
- `DEFAULT_ALGORITHM = "sha256"`
- `CHUNK_SIZE = 65536` (64KB)

#### Functions

| Function | Purpose |
|----------|---------|
| `compute_hash(data, algorithm)` | Hash raw bytes with hashlib |
| `compute_file_hash(filepath, algorithm)` | Chunked read; returns None on error |

### File: `file_integrity/manifest.py`

**Purpose:** Create and verify integrity baselines.

#### `create_manifest(directory, algorithm, exclude_patterns)`

- Walks with `base.rglob("*")`
- Excludes: __pycache__, .git, .gitignore (or custom)
- Returns: `{algorithm, files: {rel_path: {hash, size}}}`

#### `verify_manifest(directory, manifest)`

- For each file in manifest: recompute hash; missing → missing list; different → changed list
- For each file on disk (excluding __pycache__, .git, manifest.json): not in manifest → added list
- Returns: `{ok, matched, changed, added, missing}`

#### `save_manifest` / `load_manifest`

- JSON read/write; returns bool / Optional[Dict]

---

## 7. 2FA Module

### File: `twofa/backup_codes.py`

**Purpose:** Generate backup codes.

#### Format

- `XXXX-XXXX` (8 chars total)
- Charset: `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (no 0, O, 1, I, L)

#### Functions

| Function | Purpose |
|----------|---------|
| `generate_backup_codes(count=10, length=8)` | Random choice; set for uniqueness |
| `validate_backup_code_format(code)` | Check format |
| `format_backup_codes_report(codes)` | Format for display |

### File: `twofa/totp.py`

**Purpose:** Generate TOTP codes (RFC 6238).

#### With pyotp

- `pyotp.TOTP(secret, digits=6, interval=30).now()`

#### Fallback (no pyotp)

1. Strip spaces, uppercase secret
2. Base32 decode (add padding for length % 8)
3. Counter = `time.time() // 30`
4. HMAC-SHA1(key, counter_bytes)
5. Dynamic truncation: offset = last byte & 0x0F; extract 4 bytes, & 0x7FFFFFFF, mod 10^6, zero-pad

**Error:** Invalid secret returns `"Error"` (never 000000).

#### Functions

| Function | Purpose |
|----------|---------|
| `generate_totp(secret, digits=6, interval=30)` | Current TOTP code |
| `get_current_code(secret)` | Alias for 6-digit, 30-sec |
| `get_otpauth_uri(secret, name, issuer)` | otpauth:// URI for QR |

---

## 8. Base64 Module

### File: `base64_tool/encoder.py`

**Purpose:** Encode/decode Base64.

#### Functions

| Function | Returns | Purpose |
|----------|---------|---------|
| `encode_base64(text, encoding="utf-8")` | (str, Optional[str]) | Encode; error=None on success |
| `decode_base64(encoded, encoding="utf-8")` | (str, Optional[str]) | Decode; strips whitespace/newlines first |
| `is_valid_base64(s)` | bool | Check if decodable |
| `format_base64_report(mode, input_str, output_str, error)` | str | Format report |
| `_truncate(s, max_len)` | str | Truncate with ellipsis |

---

## 9. Secret Detector Module

### File: `secret_detector/patterns.py`

**Purpose:** Define regex patterns for secret detection.

#### SECRET_PATTERNS (name, regex, description)

| Name | Pattern | Description |
|------|---------|-------------|
| aws_key | `AKIA[0-9A-Z]{16}` | AWS Access Key ID |
| aws_secret | `aws_secret_access_key\s*=\s*['\"]?([A-Za-z0-9/+=]{40})` | AWS Secret Key |
| github_token | `ghp_[A-Za-z0-9]{36}` | GitHub PAT |
| github_oauth | `gho_[A-Za-z0-9]{36}` | GitHub OAuth |
| slack_token | `xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*` | Slack Token |
| stripe_key | `sk_live_[0-9a-zA-Z]{24,}` | Stripe Secret |
| stripe_pk | `pk_live_[0-9a-zA-Z]{24,}` | Stripe Publishable |
| generic_api_key | `(api_key|apikey)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{20,})` | Generic API Key |
| bearer_token | `bearer\s+([a-zA-Z0-9_\-\.]{20,})` | Bearer Token |
| jwt | `eyJ[A-Za-z0-9_-]{10,}\.eyJ...\.[A-Za-z0-9_-]{10,}` | JWT Token |
| private_key | `-----BEGIN (?:RSA \|EC \|DSA )?PRIVATE KEY-----` | Private Key |
| password_in_config | `(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{8,})['\"]` | Password in config |
| secret_in_config | `(secret)\s*[:=]\s*['\"]([^'\"]{8,})['\"]` | Secret in config |

### File: `secret_detector/detector.py`

**Purpose:** Scan text or files for secrets.

#### Data Class: `DetectionResult`

| Field | Type |
|-------|------|
| found | bool |
| secrets | List[dict] |
| total_count | int |

Each secret dict: `{type, description, snippet, line}`. Snippet is masked (first/last 4 chars).

#### Functions

| Function | Purpose |
|----------|---------|
| `scan_text(text)` | For each pattern, finditer; collect matches |
| `scan_file(filepath)` | Read file, scan_text; returns (DetectionResult, error) |
| `_mask_secret(s, show_chars=4)` | First N + "..." + last N |
| `format_detection_report(result, source)` | Format report (max 20 secrets shown) |

---

## 10. JWT Decoder Module

### File: `jwt_decoder/decoder.py`

**Purpose:** Decode JWT without verifying signature.

#### Data Class: `DecodeResult`

| Field | Type |
|-------|------|
| valid | bool |
| header | Optional[Dict] |
| payload | Optional[Dict] |
| error | Optional[str] |
| expired | bool |
| expires_at | Optional[float] |

#### Algorithm

1. Split by `.`; expect 3 parts
2. Base64url decode: replace `-`→`+`, `_`→`/`, add padding
3. JSON parse header and payload
4. If `exp` in payload: `expired = time.time() > exp`

**Important:** No signature verification. Inspection only.

---

## 11. UUID and Random Modules

### File: `uuid_gen/generator.py`

**Purpose:** Generate UUIDs.

- Uses `uuid.uuid4()`
- `generate_uuids(count)`: count clamped to 1–100

### File: `random_gen/generator.py`

**Purpose:** Generate cryptographically secure random strings.

#### Charsets

| Name | Value |
|------|-------|
| alphanumeric | ascii_letters + digits |
| hex | hexdigits.upper() |
| url-safe | ascii_letters + digits + "-_" |
| readable | Excludes 0, O, 1, l, I |

- Uses `secrets.choice(chars)` for each character
- Length clamped to 1–1024

---

## 12. Certificate Info Module

### File: `certificate_info/inspector.py`

**Purpose:** Fetch SSL/TLS certificate for a domain.

#### Data Class: `CertInfo`

| Field | Type |
|-------|------|
| domain | str |
| success | bool |
| error | Optional[str] |
| subject | Dict |
| issuer | Dict |
| not_before | Optional[str] |
| not_after | Optional[str] |
| san_list | List[str] |
| serial_number | Optional[str] |
| version | Optional[int] |

#### Implementation

1. Strip domain; remove scheme/port if present
2. `socket.create_connection((domain, 443))`
3. `ssl.create_default_context().wrap_socket(..., server_hostname=domain)`
4. `getpeercert()` → dict
5. Parse subject/issuer from list of `((attr, value),)` tuples
6. Extract DNS from subjectAltName

**Errors:** SSLError, timeout, gaierror, generic Exception.

---

## 13. WHOIS Lookup Module

### File: `whois_lookup/lookup.py`

**Purpose:** Query WHOIS for domain registration.

#### Data Class: `WhoisResult`

| Field | Type |
|-------|------|
| domain | str |
| success | bool |
| error | Optional[str] |
| registrar | Optional[str] |
| creation_date | Optional[str] |
| expiration_date | Optional[str] |
| updated_date | Optional[str] |
| name_servers | List[str] |
| raw_text | Optional[str] |

#### Implementation

- Uses `python-whois` (`whois.whois(domain)`)
- Date formatting: datetime → "%Y-%m-%d %H:%M:%S"; list → first element
- name_servers: list of first 10, lowercased

---

## 14. IP Geolocation Module

### File: `ip_geolocation/lookup.py`

**Purpose:** Look up IP location.

#### Data Class: `IpGeoResult`

| Field | Type |
|-------|------|
| ip | str |
| success | bool |
| error | Optional[str] |
| country | Optional[str] |
| region | Optional[str] |
| city | Optional[str] |
| isp | Optional[str] |
| org | Optional[str] |
| lat | Optional[float] |
| lon | Optional[float] |
| timezone | Optional[str] |

#### Implementation

- API: `http://ip-api.com/json/{ip}?fields=...`
- Localhost (127.0.0.1, ::1, localhost): returns hardcoded "Local", "Localhost", "Loopback"
- Rate limit: 45 req/min (ip-api.com)

---

## 15. QR Tool Module

### File: `qr_tool/qr_handler.py`

**Purpose:** Generate and decode QR codes.

#### Generate

- Library: `qrcode`
- `QRCode(version=1, box_size=10, border=2)`
- `add_data()` → `make(fit=True)` → `make_image()` → `save()`
- Creates parent dirs if needed

#### Decode

- Library: `pyzbar` + PIL
- `Image.open()` → `pyzbar.decode()`
- Extracts UTF-8 from each barcode
- If `validate_url=True` and data is URL: calls `url_analyzer.analyze_url()` for safety

#### Platform Note

- pyzbar import wrapped in `try/except Exception`; `HAS_PYZBAR=False` on failure
- On Windows, pyzbar often needs libzbar DLL; generate works without it

#### Data Class: `DecodeResult`

| Field | Type |
|-------|------|
| success | bool |
| data | List[str] |
| error | Optional[str] |
| url_safe | Optional[bool] |

---

## 16. Username Checker Module

### File: `username_checker/checker.py`

**Purpose:** Check if username exists on GitHub, Reddit, GitLab.

#### PLATFORMS

| Platform | URL | Check |
|----------|-----|-------|
| GitHub | `https://api.github.com/users/{username}` | 404 = available |
| Reddit | `https://www.reddit.com/user/{username}/about.json` | 404 = available |
| GitLab | `https://gitlab.com/api/v4/users?username={username}` | 200 + empty list = available |

#### Data Classes

- **PlatformResult:** platform, available (bool), error
- **CheckResult:** username, success, error, results (List[PlatformResult])

#### Validation

- Username: alphanumeric, underscore, hyphen only

---

## 17. Test Suite

### File: `run_tests.py`

**Purpose:** Run all tools via subprocess to verify they work.

#### Implementation

- `run_test(args, desc, cwd)`: `subprocess.run([sys.executable, "main.py"] + args, capture_output=True, text=True, timeout=30)`
- Success = returncode 0 (except error cases where 1 is expected)
- File baseline tests: `tempfile.mkdtemp()`, create sample.txt, create-baseline, verify, rmtree
- QR tests: generate test_qr.png, decode, unlink
- Error case: file hash nonexistent → expect returncode 1

#### Test Count

36 tests covering all modules, JSON output, and error paths.

---

## 18. Dependencies and Configuration

### pyproject.toml

```toml
[project]
name = "security-toolkit"
version = "0.1.0"
requires-python = ">=3.9"
dependencies = [
  "requests>=2.28.0",
  "idna>=3.0",
  "pyotp>=2.8.0",
  "python-whois>=0.9.0",
  "qrcode[pil]>=7.0",
  "pyzbar>=0.1.9",
]
```

### requirements.txt

Same packages, one per line.

### .python-version

`3.9` — used by uv.

### .gitignore

- `__pycache__/`, `*.pyc`, etc.
- `venv/`, `.venv/`, `env/`
- `manifest.json`
- `.idea/`, `.vscode/`

---

*Security Toolkit — Technical Documentation. For user-facing usage, see [README.md](README.md).*
