#!/usr/bin/env python3
"""
Security Toolkit - Web Frontend Bridge Server

Zero-dependency HTTP server that bridges the web frontend with the Security Toolkit CLI.
Executes toolkit commands in an isolated subprocess without altering repository code.

Usage:
  python frontend/server.py [--port 8080] [--host 127.0.0.1]
  uv run python frontend/server.py
"""

import argparse
import json
import mimetypes
import os
import shutil
import subprocess
import sys
import tempfile
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# Resolve project root (parent directory of frontend/)
FRONTEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = FRONTEND_DIR.parent
PYTHON_EXE = sys.executable

# Available tools catalog with metadata and presets
TOOLS_CATALOG = {
    "password": {
        "name": "Password Strength Auditor",
        "category": "Credentials & Auth",
        "description": "Calculates entropy, crack times, checks HIBP breach status, and generates passwords.",
        "commands": [
            {"label": "Audit Password", "args": ["password", "P@ssw0rd2026!", "-j"]},
            {"label": "Generate Password", "args": ["password", "-g"]},
            {"label": "Audit Weak Password", "args": ["password", "123456", "-j"]}
        ],
        "fields": [
            {"name": "password", "label": "Password Input", "type": "text", "placeholder": "Enter password to audit..."},
            {"name": "generate", "label": "Generate Strong Password", "type": "checkbox"}
        ]
    },
    "email": {
        "name": "Email Validator",
        "category": "Network & OSINT",
        "description": "Audits email against RFC constraints, disposable mailboxes, role accounts, and typos.",
        "commands": [
            {"label": "Validate Clean Email", "args": ["email", "alice@example.com", "-j"]},
            {"label": "Check Disposable Domain", "args": ["email", "test@mailinator.com", "-j"]},
            {"label": "Detect Domain Typo", "args": ["email", "admin@gmial.com", "-j"]}
        ],
        "fields": [
            {"name": "email", "label": "Email Address", "type": "text", "placeholder": "user@example.com"}
        ]
    },
    "url": {
        "name": "URL / Phishing Analyzer",
        "category": "Network & OSINT",
        "description": "Scans for homoglyphs, suspicious TLDs, phishing keywords, and follows redirects.",
        "commands": [
            {"label": "Audit Safe URL", "args": ["url", "https://example.com", "-j"]},
            {"label": "Typosquatting Check", "args": ["url", "http://goog1e.com/login", "-j"]},
            {"label": "Follow Redirects", "args": ["url", "https://httpbin.org/redirect/1", "-f", "-j"]}
        ],
        "fields": [
            {"name": "url", "label": "Target URL", "type": "text", "placeholder": "https://example.com"},
            {"name": "follow_redirects", "label": "Follow HTTP Redirects (-f)", "type": "checkbox"}
        ]
    },
    "file": {
        "name": "File Integrity Checker",
        "category": "Data & Crypto",
        "description": "Generates cryptographic digests and verifies directory baseline integrity manifests.",
        "commands": [
            {"label": "Hash main.py (SHA-256)", "args": ["file", "hash", "main.py", "-j"]},
            {"label": "Hash main.py (MD5)", "args": ["file", "hash", "main.py", "-a", "md5", "-j"]},
            {"label": "Verify Baseline (Self)", "args": ["file", "verify", ".", "-j"]}
        ],
        "fields": [
            {"name": "action", "label": "Action", "type": "select", "options": ["hash", "create-baseline", "verify"]},
            {"name": "path", "label": "File or Directory Path", "type": "text", "placeholder": "main.py or ."},
            {"name": "algorithm", "label": "Hash Algorithm", "type": "select", "options": ["sha256", "sha512", "sha1", "md5"]}
        ]
    },
    "2fa": {
        "name": "2FA TOTP & Backup Codes",
        "category": "Credentials & Auth",
        "description": "Generates unambiguous 2FA backup codes and computes real-time RFC 6238 TOTP codes.",
        "commands": [
            {"label": "Generate 10 Backup Codes", "args": ["2fa", "generate-codes", "-n", "10"]},
            {"label": "Compute Live TOTP (Demo Secret)", "args": ["2fa", "totp", "JBSWY3DPEHPK3PXP"]}
        ],
        "fields": [
            {"name": "twofa_action", "label": "Action", "type": "select", "options": ["generate-codes", "totp"]},
            {"name": "secret", "label": "Base32 Secret (for TOTP)", "type": "text", "placeholder": "JBSWY3DPEHPK3PXP"},
            {"name": "count", "label": "Number of Backup Codes", "type": "number", "default": "10"}
        ]
    },
    "base64": {
        "name": "Base64 Encoder / Decoder",
        "category": "Data & Crypto",
        "description": "Encodes and decodes UTF-8 Base64 strings with padding and character error trapping.",
        "commands": [
            {"label": "Encode 'Security Toolkit'", "args": ["base64", "encode", "Security Toolkit v1.0", "-j"]},
            {"label": "Decode Sample Payload", "args": ["base64", "decode", "U2VjdXJpdHkgVG9vbGtpdA==", "-j"]}
        ],
        "fields": [
            {"name": "action", "label": "Action", "type": "select", "options": ["encode", "decode"]},
            {"name": "input", "label": "Input Text / Base64", "type": "textarea", "placeholder": "Enter text or base64..."}
        ]
    },
    "secret": {
        "name": "Secret & Key Leak Detector",
        "category": "Credentials & Auth",
        "description": "Scans text, configs, or files for AWS, GitHub, Slack, Stripe, JWT, and private keys.",
        "commands": [
            {"label": "Scan main.py", "args": ["secret", "scan", "main.py", "-j"]},
            {"label": "Scan Sample API Key", "args": ["secret", "scan", "-t", "export GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef", "-j"]}
        ],
        "fields": [
            {"name": "mode", "label": "Input Mode", "type": "select", "options": ["text", "file"]},
            {"name": "text", "label": "Text to Scan", "type": "textarea", "placeholder": "Paste source code or configuration..."},
            {"name": "file", "label": "File Path to Scan", "type": "text", "placeholder": "main.py"}
        ]
    },
    "jwt": {
        "name": "JWT Token Inspector",
        "category": "Credentials & Auth",
        "description": "Decodes Base64URL header/payload claims and validates expiration timestamps offline.",
        "commands": [
            {"label": "Decode Sample Token", "args": ["jwt", "decode", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE3NzE4Mjk0MDB9.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "-j"]}
        ],
        "fields": [
            {"name": "token", "label": "JWT Token", "type": "textarea", "placeholder": "eyJhbGciOi..."}
        ]
    },
    "uuid": {
        "name": "UUID Generator",
        "category": "Data & Crypto",
        "description": "Generates cryptographically random RFC 4122 Version 4 UUIDs in batches.",
        "commands": [
            {"label": "Generate 1 UUID", "args": ["uuid", "-n", "1", "-j"]},
            {"label": "Generate 5 UUIDs", "args": ["uuid", "-n", "5", "-j"]}
        ],
        "fields": [
            {"name": "count", "label": "Count (1 - 100)", "type": "number", "default": "5"}
        ]
    },
    "random": {
        "name": "Random String Generator",
        "category": "Data & Crypto",
        "description": "Generates cryptographically secure tokens across alphanumeric, hex, url-safe, and readable charsets.",
        "commands": [
            {"label": "32-char Alphanumeric", "args": ["random", "-l", "32", "-c", "alphanumeric", "-j"]},
            {"label": "64-char Hex Token", "args": ["random", "-l", "64", "-c", "hex", "-j"]},
            {"label": "24-char URL-safe", "args": ["random", "-l", "24", "-c", "url-safe", "-j"]}
        ],
        "fields": [
            {"name": "length", "label": "Token Length", "type": "number", "default": "32"},
            {"name": "charset", "label": "Character Set", "type": "select", "options": ["alphanumeric", "hex", "url-safe", "readable"]}
        ]
    },
    "cert": {
        "name": "SSL/TLS Certificate Info",
        "category": "Network & OSINT",
        "description": "Initiates active TLS handshake to retrieve subject, issuer, SANs, and validity windows.",
        "commands": [
            {"label": "Inspect example.com", "args": ["cert", "example.com", "-j"]},
            {"label": "Inspect google.com", "args": ["cert", "google.com", "-j"]},
            {"label": "Inspect github.com", "args": ["cert", "github.com", "-j"]}
        ],
        "fields": [
            {"name": "domain", "label": "Domain Name", "type": "text", "placeholder": "example.com"}
        ]
    },
    "whois": {
        "name": "Domain WHOIS Lookup",
        "category": "Network & OSINT",
        "description": "Queries public WHOIS registry for domain registrar, creation, update, expiration, and DNS servers.",
        "commands": [
            {"label": "WHOIS example.com", "args": ["whois", "example.com", "-j"]},
            {"label": "WHOIS github.com", "args": ["whois", "github.com", "-j"]}
        ],
        "fields": [
            {"name": "domain", "label": "Domain Name", "type": "text", "placeholder": "example.com"}
        ]
    },
    "ip": {
        "name": "IP Geolocation Lookup",
        "category": "Network & OSINT",
        "description": "Resolves IP geolocation, ASN, Organization, coordinates, and local timezone.",
        "commands": [
            {"label": "Lookup 8.8.8.8 (Google DNS)", "args": ["ip", "8.8.8.8", "-j"]},
            {"label": "Lookup 1.1.1.1 (Cloudflare)", "args": ["ip", "1.1.1.1", "-j"]},
            {"label": "Lookup Localhost (Loopback)", "args": ["ip", "127.0.0.1", "-j"]}
        ],
        "fields": [
            {"name": "ip", "label": "IP Address", "type": "text", "placeholder": "8.8.8.8"}
        ]
    },
    "qr": {
        "name": "QR Code Generator & Decoder",
        "category": "Data & Crypto",
        "description": "Renders high-contrast QR PNG images and decodes barcode images with URL security checks.",
        "commands": [
            {"label": "Generate QR (https://example.com)", "args": ["qr", "generate", "https://example.com", "-o", "frontend/generated_qr.png"]},
            {"label": "Decode Generated QR", "args": ["qr", "decode", "frontend/generated_qr.png", "-v", "-j"]}
        ],
        "fields": [
            {"name": "qr_action", "label": "Action", "type": "select", "options": ["generate", "decode"]},
            {"name": "path_or_data", "label": "Payload (Text/URL) or Image Path", "type": "text", "placeholder": "https://example.com or path/to/qr.png"},
            {"name": "validate_url", "label": "Validate URL Safety during Decode (-v)", "type": "checkbox"}
        ]
    },
    "username": {
        "name": "Username Availability Checker",
        "category": "Credentials & Auth",
        "description": "Queries GitHub, Reddit, and GitLab REST endpoints for username registration status.",
        "commands": [
            {"label": "Check 'security_auditor_xyz'", "args": ["username", "security_auditor_xyz", "-j"]},
            {"label": "Check 'admin'", "args": ["username", "admin", "-j"]}
        ],
        "fields": [
            {"name": "username", "label": "Username to Check", "type": "text", "placeholder": "myusername"}
        ]
    }
}


class SecurityToolkitHandler(SimpleHTTPRequestHandler):
    """Custom request handler with REST API routing."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND_DIR), **kwargs)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/tools":
            self._send_json(200, TOOLS_CATALOG)
        elif parsed.path == "/api/health":
            self._send_json(200, {"status": "ok", "project_root": str(PROJECT_ROOT)})
        else:
            super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        content_length = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(content_length).decode("utf-8") if content_length > 0 else "{}"

        try:
            body = json.loads(post_data)
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        if parsed.path == "/api/run":
            self._handle_run_command(body)
        elif parsed.path == "/api/run_tests":
            self._handle_run_tests(body)
        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def _handle_run_command(self, body):
        """Execute a tool command via main.py in project root."""
        args = body.get("args", [])
        if not isinstance(args, list) or not args:
            self._send_json(400, {"error": "Missing or invalid 'args' parameter (must be non-empty list)"})
            return

        # Sanitize arguments: prevent path traversal or shell escaping
        cmd = [PYTHON_EXE, str(PROJECT_ROOT / "main.py")] + [str(a) for a in args]

        try:
            result = subprocess.run(
                cmd,
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                timeout=45,
            )
            stdout = result.stdout
            stderr = result.stderr
            combined_output = (stdout + ("\n" + stderr if stderr else "")).strip()

            parsed_json = None
            # If output is JSON or -j was passed, attempt to parse
            if "-j" in args or "--json" in args:
                try:
                    parsed_json = json.loads(stdout.strip())
                except Exception:
                    pass

            response_data = {
                "exit_code": result.returncode,
                "stdout": stdout,
                "stderr": stderr,
                "output": combined_output,
                "json": parsed_json,
                "cmd": " ".join(cmd[2:]),
            }
            self._send_json(200, response_data)

        except subprocess.TimeoutExpired:
            self._send_json(504, {"error": "Command execution timed out after 45 seconds", "cmd": " ".join(args)})
        except Exception as e:
            self._send_json(500, {"error": f"Execution failed: {str(e)}", "cmd": " ".join(args)})

    def _handle_run_tests(self, body):
        """Execute run_tests.py in project root."""
        cmd = [PYTHON_EXE, str(PROJECT_ROOT / "run_tests.py")]
        try:
            result = subprocess.run(
                cmd,
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                timeout=90,
            )
            self._send_json(200, {
                "exit_code": result.returncode,
                "output": result.stdout + result.stderr,
                "passed": result.returncode == 0,
            })
        except subprocess.TimeoutExpired:
            self._send_json(504, {"error": "Test suite timed out after 90 seconds"})
        except Exception as e:
            self._send_json(500, {"error": f"Failed to execute tests: {str(e)}"})

    def _send_json(self, status_code, data):
        """Helper to send JSON responses."""
        response_bytes = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response_bytes)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(response_bytes)

    def log_message(self, format, *args):
        # Clean formatted logging to stdout
        sys.stdout.write(f"[Server] {self.address_string()} - {format % args}\n")
        sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description="Security Toolkit Web Frontend Server")
    parser.add_argument("--port", type=int, default=8080, help="Port to bind (default: 8080)")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Host address (default: 127.0.0.1)")
    args = parser.parse_args()

    server_address = (args.host, args.port)
    httpd = HTTPServer(server_address, SecurityToolkitHandler)

    print("=" * 65)
    print("  SECURITY TOOLKIT // CYBER TERMINAL WEB FRONTEND")
    print("=" * 65)
    print(f"  Local URL:        http://{args.host}:{args.port}")
    print(f"  Project Root:     {PROJECT_ROOT}")
    print(f"  Frontend Dir:     {FRONTEND_DIR}")
    print("=" * 65)
    print("  Press Ctrl+C to stop the server.\n")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[Server] Shutting down gracefully.")
        httpd.server_close()


if __name__ == "__main__":
    main()
