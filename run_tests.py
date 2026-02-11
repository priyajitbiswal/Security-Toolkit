"""
Run all Security Toolkit tools to verify they work.

Execute from project root: uv run python run_tests.py
Or: python run_tests.py

Each test runs a tool and checks that it completes without crashing.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Ensure we run from project root
ROOT = Path(__file__).parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Basic tests: (module_args, description)
TESTS = [
    (["password", "TestPass123"], "Password strength"),
    (["password", "-g"], "Password generate"),
    (["password", "123456", "-j"], "Password JSON"),
    (["email", "user@example.com"], "Email validator"),
    (["email", "invalid@", "-j"], "Email invalid JSON"),
    (["url", "https://example.com"], "URL analyzer"),
    (["url", "http://goog1e.com", "-j"], "URL typosquatting JSON"),
    (["file", "hash", "main.py"], "File hash"),
    (["file", "hash", "main.py", "-a", "md5"], "File hash MD5"),
    (["2fa", "generate-codes", "-n", "3"], "2FA backup codes"),
    (["2fa", "totp", "JBSWY3DPEHPK3PXP"], "2FA TOTP"),
    (["base64", "encode", "hello"], "Base64 encode"),
    (["base64", "decode", "aGVsbG8="], "Base64 decode"),
    (["base64", "decode", "invalid!!!", "-j"], "Base64 invalid JSON"),
    (["secret", "scan", "main.py"], "Secret detector"),
    (["secret", "scan", "main.py", "-j"], "Secret JSON"),
    (["secret", "scan", "nonexistent.txt"], "Secret nonexistent file"),
    (["jwt", "decode", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"], "JWT decoder"),
    (["jwt", "decode", "bad.token", "-j"], "JWT invalid JSON"),
    (["uuid", "-n", "2"], "UUID generator"),
    (["uuid", "-n", "3", "-j"], "UUID JSON"),
    (["random", "-l", "16", "-c", "hex"], "Random hex"),
    (["random", "-l", "8", "-c", "url-safe", "-j"], "Random url-safe JSON"),
    (["cert", "example.com"], "Certificate info"),
    (["cert", "example.com", "-j"], "Certificate JSON"),
    (["whois", "example.com"], "WHOIS lookup"),
    (["whois", "example.com", "-j"], "WHOIS JSON"),
    (["ip", "8.8.8.8"], "IP geolocation"),
    (["ip", "127.0.0.1", "-j"], "IP localhost JSON"),
    (["username", "testuser12345xyz"], "Username checker"),
    (["username", "testuser12345xyz", "-j"], "Username JSON"),
]

# QR tests (generate works; decode may fail on Windows without libzbar)
QR_TESTS = [
    (["qr", "generate", "https://example.com", "-o", "test_qr.png"], "QR generate"),
    (["qr", "decode", "test_qr.png"], "QR decode"),
]


def run_test(args, desc, cwd=None):
    """Run a single test. Returns (success, output)."""
    cmd = [sys.executable, "main.py"] + args
    try:
        result = subprocess.run(
            cmd,
            cwd=cwd or ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = result.stdout + result.stderr
        return result.returncode == 0, out
    except subprocess.TimeoutExpired:
        return False, "Timeout"
    except Exception as e:
        return False, str(e)


def main():
    print("=" * 60)
    print("Security Toolkit - Full Test Suite")
    print("=" * 60)

    passed = 0
    failed = 0

    # Basic tests
    for args, desc in TESTS:
        expect_fail = "exits 1" in desc or "nonexistent" in desc.lower()
        ok, out = run_test(args, desc)
        if expect_fail:
            # We expect exit code 1 (ok=False) for error cases
            if not ok and "Error" in out:
                print(f"  OK   {desc}")
                passed += 1
            else:
                print(f"  FAIL {desc}")
                failed += 1
        elif ok:
            print(f"  OK   {desc}")
            passed += 1
        else:
            print(f"  FAIL {desc}")
            if out and len(out) < 300:
                for line in out.strip().split("\n")[:3]:
                    print(f"       {line[:80]}")
            failed += 1

    # File create-baseline and verify (temp dir)
    tmpdir = tempfile.mkdtemp(prefix="sec_toolkit_test_")
    try:
        (Path(tmpdir) / "sample.txt").write_text("test content")
        ok1, _ = run_test(["file", "create-baseline", tmpdir], "File create-baseline", cwd=ROOT)
        ok2, _ = run_test(["file", "verify", tmpdir], "File verify", cwd=ROOT)
        if ok1:
            print(f"  OK   File create-baseline")
            passed += 1
        else:
            print(f"  FAIL File create-baseline")
            failed += 1
        if ok2:
            print(f"  OK   File verify")
            passed += 1
        else:
            print(f"  FAIL File verify")
            failed += 1
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    # QR tests
    qr_file = ROOT / "test_qr.png"
    for args, desc in QR_TESTS:
        ok, out = run_test(args, desc)
        if ok:
            print(f"  OK   {desc}")
            passed += 1
        else:
            # QR decode often fails on Windows (pyzbar needs libzbar DLL)
            if "decode" in desc.lower():
                print(f"  SKIP {desc} (pyzbar/libzbar on Windows)")
            else:
                print(f"  FAIL {desc}")
                failed += 1

    if qr_file.exists():
        qr_file.unlink(missing_ok=True)

    # Edge case: nonexistent file should exit with code 1
    ok, out = run_test(["file", "hash", "nonexistent.txt"], "File hash nonexistent")
    if not ok and "Error" in out and "not found" in out.lower():
        print(f"  OK   File hash nonexistent (exits 1 on error)")
        passed += 1
    else:
        print(f"  FAIL File hash nonexistent (expected exit 1)")
        failed += 1

    print("=" * 60)
    print(f"Results: {passed} passed, {failed} failed")
    print("=" * 60)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
