"""
Security Toolkit - Unified command-line interface for all security modules.

Run from project root: python main.py <module> [options]

Examples:
  python main.py password "mypass"     # Check password strength
  python main.py email user@test.com  # Validate email
  python main.py url https://example.com
  python main.py file hash document.pdf
  python main.py 2fa generate-codes
  python main.py base64 encode "hello"
  python main.py secret scan config.json
  python main.py jwt decode "eyJ..."
  python main.py uuid -n 5
  python main.py cert example.com
  python main.py whois example.com
  python main.py ip 8.8.8.8
  python main.py qr generate "https://example.com" -o qr.png
  python main.py username myuser

Use -j or --json for machine-readable output where supported.
"""

import argparse
import json
import sys
from pathlib import Path


def cmd_password(args):
    """Password strength auditor."""
    from password import (
        calculate_security_score,
        format_report,
        estimate_crack_time,
        format_time_report,
        generate_password,
        generate_passphrase,
    )
    from password.utils import load_dictionary

    try:
        from password.hibp_checker import check_hibp
        has_hibp = True
    except ImportError:
        has_hibp = False

    if args.generate:
        print("Strong password:", generate_password(16))
        print("Or passphrase:", generate_passphrase(4))
        return

    password = args.password or input("Enter password to check: ").strip()
    if not password:
        print("No password entered.")
        return

    dictionary = load_dictionary()
    score_result = calculate_security_score(password, dictionary)
    time_result = estimate_crack_time(password)

    if has_hibp:
        breached, count = check_hibp(password)
        if breached:
            score_result["hibp_breached"] = True
            score_result["recommendations"].insert(
                0, f"WARNING: This password appeared in {count:,} data breaches!"
            )

    if args.json:
        out = {
            "score": score_result["score"],
            "level": score_result["level"],
            "recommendations": score_result["recommendations"],
            "time_to_crack": time_result["time_formatted"],
            "hibp_breached": score_result.get("hibp_breached", False),
        }
        print(json.dumps(out, indent=2))
        return

    print("\n" + "=" * 50)
    print("PASSWORD STRENGTH AUDITOR")
    print("=" * 50)
    print(f"\nChecking: {'*' * len(password)}\n")
    print(format_report(score_result))
    print()
    print(format_time_report(time_result))
    print("\n" + "=" * 50)
    print("VERDICT")
    print("=" * 50)
    score = score_result["score"]
    print(f"Score: {score}/100  |  Level: {score_result['level']}")
    if score_result.get("hibp_breached"):
        print("\n*** This password has been leaked. Do not use it! ***")
    elif score < 40:
        print("\n*** This password is weak. Change it. ***")
    elif score < 60:
        print("\n*** Password is okay but could be stronger. ***")
    else:
        print("\n*** This password looks good! ***")
    print("=" * 50)


def cmd_email(args):
    """Email validator."""
    from email_validator import validate_email
    from email_validator.validator import format_validation_report

    email = args.email or input("Enter email to validate: ").strip()
    if not email:
        print("No email entered.")
        return

    result = validate_email(email)

    if args.json:
        print(json.dumps({
            "valid": result.valid,
            "email": result.email,
            "issues": result.issues,
            "suggestions": result.suggestions,
            "is_disposable": result.is_disposable,
            "is_role_address": result.is_role_address,
            "typo_correction": result.typo_correction,
        }, indent=2))
        return

    print(format_validation_report(result))


def cmd_url(args):
    """URL/phishing analyzer."""
    from url_analyzer import analyze_url
    from url_analyzer.analyzer import format_analysis_report

    url = args.url or input("Enter URL to analyze: ").strip()
    if not url:
        print("No URL entered.")
        return

    result = analyze_url(url, follow_redirects=args.follow_redirects)

    if args.json:
        print(json.dumps({
            "url": result.url,
            "safe": result.safe,
            "domain": result.domain,
            "uses_https": result.uses_https,
            "issues": result.issues,
            "warnings": result.warnings,
            "final_url": result.final_url,
        }, indent=2))
        return

    print(format_analysis_report(result))


def cmd_file(args):
    """File integrity checker."""
    from file_integrity import create_manifest, verify_manifest
    from file_integrity.manifest import save_manifest, load_manifest

    if args.file_action == "hash":
        from file_integrity.hasher import compute_file_hash
        path = Path(args.path)
        if not path.exists():
            print(f"Error: Path not found: {path}")
            sys.exit(1)
        if path.is_dir():
            print("Error: Please provide a file path, not a directory. Use create-baseline for directories.")
            sys.exit(1)
        h = compute_file_hash(path, args.algorithm or "sha256")
        if h:
            print(f"{args.algorithm or 'sha256'}: {h}")
        else:
            print("Error: Could not read file or compute hash.")
            sys.exit(1)

    elif args.file_action == "create-baseline":
        path = Path(args.path)
        if not path.exists():
            print(f"Error: Path not found: {path}")
            sys.exit(1)
        if path.is_file():
            print("Error: Please provide a directory path for create-baseline, not a file.")
            sys.exit(1)
        manifest = create_manifest(args.path, args.algorithm or "sha256")
        out_path = Path(args.path) / "manifest.json"
        if save_manifest(manifest, out_path):
            print(f"Baseline created: {len(manifest['files'])} files -> {out_path}")
        else:
            print("Error: Failed to save manifest.")
            sys.exit(1)

    elif args.file_action == "verify":
        path = Path(args.path)
        if not path.exists():
            print(f"Error: Path not found: {path}")
            sys.exit(1)
        manifest_path = Path(args.path) / "manifest.json"
        manifest = load_manifest(manifest_path)
        if not manifest:
            print(f"Error: Manifest not found at {manifest_path}. Run create-baseline first.")
            sys.exit(1)
        result = verify_manifest(args.path, manifest)
        if args.json:
            print(json.dumps(result, indent=2))
            return
        print("=" * 50)
        print("FILE INTEGRITY VERIFICATION")
        print("=" * 50)
        print(f"Status: {'OK' if result['ok'] else 'CHANGES DETECTED'}")
        print(f"Matched: {len(result['matched'])} files")
        if result["changed"]:
            print(f"Changed: {len(result['changed'])}")
            for c in result["changed"][:5]:
                print(f"  - {c['path']}")
        if result["missing"]:
            print(f"Missing: {len(result['missing'])}")
            for m in result["missing"][:5]:
                print(f"  - {m}")
        if result["added"]:
            print(f"Added: {len(result['added'])}")
            for a in result["added"][:5]:
                print(f"  - {a}")
        print("=" * 50)


def cmd_base64(args):
    """Base64 encode/decode."""
    from base64_tool import encode_base64, decode_base64
    from base64_tool.encoder import format_base64_report

    text = args.input or input("Enter text: ").strip()
    if not text:
        print("No input provided.")
        return

    if args.action == "encode":
        encoded, err = encode_base64(text)
        if args.json:
            print(json.dumps({"action": "encode", "input": text, "output": encoded, "error": err}, indent=2))
        else:
            print(format_base64_report("encode", text, encoded, err))
    else:  # decode
        decoded, err = decode_base64(text)
        if args.json:
            print(json.dumps({"action": "decode", "input": text, "output": decoded, "error": err}, indent=2))
        else:
            print(format_base64_report("decode", text, decoded, err))


def cmd_secret(args):
    """Secret/API key detector."""
    import sys
    from secret_detector import scan_text, scan_file
    from secret_detector.detector import format_detection_report

    if args.file:
        result, err = scan_file(args.file)
        if err:
            print(f"Error: {err}")
            sys.exit(1)
        source = args.file
    else:
        text = args.text
        if not text and not sys.stdin.isatty():
            text = sys.stdin.read()
        if not text:
            text = input("Paste text to scan: ").strip()
        if not text:
            print("No input provided.")
            return
        result = scan_text(text)
        source = "stdin"

    if args.json:
        out = {
            "found": result.found,
            "count": result.total_count,
            "secrets": result.secrets,
        }
        print(json.dumps(out, indent=2))
        return

    print(format_detection_report(result, source))


def cmd_jwt(args):
    """JWT decoder."""
    from jwt_decoder import decode_jwt
    from jwt_decoder.decoder import format_jwt_report

    token = args.token or input("Paste JWT token: ").strip()
    if not token:
        print("No token provided.")
        return

    result = decode_jwt(token)

    if args.json:
        out = {
            "valid": result.valid,
            "header": result.header,
            "payload": result.payload,
            "expired": result.expired,
            "expires_at": result.expires_at,
            "error": result.error,
        }
        print(json.dumps(out, indent=2, default=str))
        return

    print(format_jwt_report(result))


def cmd_uuid(args):
    """UUID generator."""
    from uuid_gen import generate_uuid, generate_uuids
    from uuid_gen.generator import format_uuid_report

    count = max(1, min(args.count or 1, 100))
    uuids = generate_uuids(count)

    if args.json:
        out = {"uuids": uuids, "count": len(uuids)}
        print(json.dumps(out, indent=2))
        return
    print(format_uuid_report(uuids, count))


def cmd_random(args):
    """Random string generator."""
    from random_gen import generate_random_string
    from random_gen.generator import format_random_report

    length = args.length or 32
    charset = args.charset or "alphanumeric"
    result = generate_random_string(length=length, charset=charset)

    if args.json:
        print(json.dumps({"length": length, "charset": charset, "result": result}, indent=2))
        return
    print(format_random_report(result, length, charset))


def cmd_cert(args):
    """SSL/TLS certificate info."""
    from certificate_info import get_certificate_info
    from certificate_info.inspector import format_cert_report

    domain = args.domain or input("Enter domain: ").strip()
    if not domain:
        print("No domain provided.")
        return

    info = get_certificate_info(domain)
    if args.json:
        out = {
            "domain": info.domain,
            "success": info.success,
            "error": info.error,
            "subject": info.subject,
            "issuer": info.issuer,
            "not_before": info.not_before,
            "not_after": info.not_after,
            "san_list": info.san_list,
        }
        print(json.dumps(out, indent=2))
        return
    print(format_cert_report(info))


def cmd_whois(args):
    """Domain WHOIS lookup."""
    from whois_lookup import lookup_domain
    from whois_lookup.lookup import format_whois_report

    domain = args.domain or input("Enter domain: ").strip()
    if not domain:
        print("No domain provided.")
        return

    result = lookup_domain(domain)
    if args.json:
        out = {
            "domain": result.domain,
            "success": result.success,
            "error": result.error,
            "registrar": result.registrar,
            "creation_date": result.creation_date,
            "expiration_date": result.expiration_date,
            "updated_date": result.updated_date,
            "name_servers": result.name_servers,
        }
        print(json.dumps(out, indent=2))
        return
    print(format_whois_report(result))


def cmd_ip(args):
    """IP geolocation lookup."""
    from ip_geolocation import lookup_ip
    from ip_geolocation.lookup import format_ip_report

    ip_addr = args.ip or input("Enter IP address: ").strip()
    if not ip_addr:
        print("No IP provided.")
        return

    result = lookup_ip(ip_addr)
    if args.json:
        out = {
            "ip": result.ip,
            "success": result.success,
            "error": result.error,
            "country": result.country,
            "region": result.region,
            "city": result.city,
            "isp": result.isp,
            "org": result.org,
            "lat": result.lat,
            "lon": result.lon,
            "timezone": result.timezone,
        }
        print(json.dumps(out, indent=2))
        return
    print(format_ip_report(result))


def cmd_qr(args):
    """QR code generate/decode."""
    from qr_tool import generate_qr, decode_qr
    from qr_tool.qr_handler import format_qr_decode_report

    if args.qr_action == "generate":
        data = args.path_or_data or input("Enter text/URL to encode: ").strip()
        if not data:
            print("No data provided.")
            return
        out_path = args.output or "qrcode.png"
        ok, err = generate_qr(data, out_path)
        if err:
            print(f"Error: {err}")
            sys.exit(1)
        print(f"QR code saved to: {out_path}")

    else:  # decode
        path = args.path_or_data or input("Enter image path: ").strip()
        if not path:
            print("No image path provided.")
            return
        result = decode_qr(path, validate_url=args.validate_url)
        if args.json:
            out = {
                "success": result.success,
                "data": result.data,
                "error": result.error,
                "url_safe": result.url_safe,
            }
            print(json.dumps(out, indent=2))
            return
        print(format_qr_decode_report(result, path))


def cmd_username(args):
    """Username availability checker."""
    from username_checker import check_username
    from username_checker.checker import format_username_report

    username = args.username or input("Enter username to check: ").strip()
    if not username:
        print("No username provided.")
        return

    result = check_username(username)
    if args.json:
        out = {
            "username": result.username,
            "success": result.success,
            "error": result.error,
            "results": [
                {"platform": r.platform, "available": r.available, "error": r.error}
                for r in result.results
            ],
        }
        print(json.dumps(out, indent=2))
        return
    print(format_username_report(result))


def cmd_2fa(args):
    """2FA backup code generator / TOTP."""
    print("=" * 50)
    print("2FA BACKUP CODES")
    print("=" * 50)
    print()

    if args.twofa_action == "generate-codes":
        from twofa import generate_backup_codes
        from twofa.backup_codes import format_backup_codes_report
        codes = generate_backup_codes(count=args.count or 10)
        print(format_backup_codes_report(codes))

    elif args.twofa_action == "totp":
        from twofa import get_current_code
        secret = args.secret or input("Enter TOTP secret (base32): ").strip()
        if not secret:
            print("No secret entered.")
            return
        code = get_current_code(secret)
        if code == "Error":
            print("Invalid secret. Check that you entered the correct base32 secret.")
        else:
            print(f"Current TOTP code: {code}")
            print("(Code changes every 30 seconds)")
        print("=" * 50)


def main():
    parser = argparse.ArgumentParser(
        description="Security Toolkit - Password, Email, URL, File, 2FA, Base64, Secret, JWT, UUID, Random, Cert, WHOIS, IP, QR, Username",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py password "MyPass123"
  python main.py password --generate
  python main.py email user@example.com
  python main.py url https://example.com
  python main.py file hash document.pdf
  python main.py file create-baseline ./myproject
  python main.py file verify ./myproject
  python main.py 2fa generate-codes
  python main.py 2fa totp JBSWY3DPEHPK3PXP
  python main.py base64 encode "hello"
  python main.py base64 decode "aGVsbG8="
  python main.py secret scan config.json
  python main.py jwt decode "eyJ..."
  python main.py uuid -n 5
  python main.py random -l 32 -c hex
  python main.py cert example.com
  python main.py whois example.com
  python main.py ip 8.8.8.8
  python main.py qr generate "https://example.com" -o qr.png
  python main.py qr decode qr.png --validate-url
  python main.py username myuser
        """,
    )
    subparsers = parser.add_subparsers(dest="module", required=True)

    # password
    p_password = subparsers.add_parser("password", help="Password strength auditor")
    p_password.add_argument("password", nargs="?", help="Password to check")
    p_password.add_argument("-g", "--generate", action="store_true", help="Generate strong password")
    p_password.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_password.set_defaults(func=cmd_password)

    # email
    p_email = subparsers.add_parser("email", help="Email validator")
    p_email.add_argument("email", nargs="?", help="Email to validate")
    p_email.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_email.set_defaults(func=cmd_email)

    # url
    p_url = subparsers.add_parser("url", help="URL/phishing analyzer")
    p_url.add_argument("url", nargs="?", help="URL to analyze")
    p_url.add_argument("-f", "--follow-redirects", action="store_true", help="Follow redirects")
    p_url.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_url.set_defaults(func=cmd_url)

    # file
    p_file = subparsers.add_parser("file", help="File integrity checker")
    p_file.add_argument("file_action", choices=["hash", "create-baseline", "verify"])
    p_file.add_argument("path", help="File or directory path")
    p_file.add_argument("-a", "--algorithm", choices=["md5", "sha1", "sha256", "sha512"], default="sha256")
    p_file.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_file.set_defaults(func=cmd_file)

    # 2fa
    p_2fa = subparsers.add_parser("2fa", help="2FA backup codes / TOTP")
    p_2fa.add_argument("twofa_action", choices=["generate-codes", "totp"])
    p_2fa.add_argument("secret", nargs="?", help="TOTP secret (for totp action)")
    p_2fa.add_argument("-n", "--count", type=int, default=10, help="Number of backup codes")
    p_2fa.set_defaults(func=cmd_2fa)

    # base64
    p_b64 = subparsers.add_parser("base64", help="Base64 encode/decode")
    p_b64.add_argument("action", choices=["encode", "decode"])
    p_b64.add_argument("input", nargs="?", help="Text to encode/decode")
    p_b64.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_b64.set_defaults(func=cmd_base64)

    # secret
    p_secret = subparsers.add_parser("secret", help="Secret/API key detector")
    p_secret.add_argument("action", choices=["scan"])
    p_secret.add_argument("file", nargs="?", help="File to scan (omit to scan stdin)")
    p_secret.add_argument("-t", "--text", help="Text to scan (alternative to file)")
    p_secret.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_secret.set_defaults(func=cmd_secret)

    # jwt
    p_jwt = subparsers.add_parser("jwt", help="JWT decoder")
    p_jwt.add_argument("action", choices=["decode"])
    p_jwt.add_argument("token", nargs="?", help="JWT token to decode")
    p_jwt.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_jwt.set_defaults(func=cmd_jwt)

    # uuid
    p_uuid = subparsers.add_parser("uuid", help="UUID generator")
    p_uuid.add_argument("-n", "--count", type=int, default=1, help="Number of UUIDs")
    p_uuid.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_uuid.set_defaults(func=cmd_uuid)

    # random
    p_random = subparsers.add_parser("random", help="Random string generator")
    p_random.add_argument("-l", "--length", type=int, default=32, help="String length")
    p_random.add_argument("-c", "--charset", choices=["alphanumeric", "hex", "url-safe", "readable"], default="alphanumeric")
    p_random.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_random.set_defaults(func=cmd_random)

    # cert
    p_cert = subparsers.add_parser("cert", help="SSL/TLS certificate info")
    p_cert.add_argument("domain", nargs="?", help="Domain to check")
    p_cert.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_cert.set_defaults(func=cmd_cert)

    # whois
    p_whois = subparsers.add_parser("whois", help="Domain WHOIS lookup")
    p_whois.add_argument("domain", nargs="?", help="Domain to look up")
    p_whois.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_whois.set_defaults(func=cmd_whois)

    # ip
    p_ip = subparsers.add_parser("ip", help="IP geolocation lookup")
    p_ip.add_argument("ip", nargs="?", help="IP address to look up")
    p_ip.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_ip.set_defaults(func=cmd_ip)

    # qr
    p_qr = subparsers.add_parser("qr", help="QR code generate/decode")
    p_qr.add_argument("qr_action", choices=["generate", "decode"])
    p_qr.add_argument("path_or_data", nargs="?", help="Text/URL (generate) or image path (decode)")
    p_qr.add_argument("-o", "--output", help="Output file (generate, default: qrcode.png)")
    p_qr.add_argument("-v", "--validate-url", action="store_true", help="Validate URL if decoded (decode)")
    p_qr.add_argument("-j", "--json", action="store_true", help="JSON output (decode)")
    p_qr.set_defaults(func=cmd_qr)

    # username
    p_username = subparsers.add_parser("username", help="Username availability checker")
    p_username.add_argument("username", nargs="?", help="Username to check")
    p_username.add_argument("-j", "--json", action="store_true", help="JSON output")
    p_username.set_defaults(func=cmd_username)

    args = parser.parse_args()

    # Pass --json to subcommands that need it
    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
