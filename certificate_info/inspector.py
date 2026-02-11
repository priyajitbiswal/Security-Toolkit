"""
Certificate Info - Inspect SSL/TLS certificates for a domain.

Shows issuer, subject, validity dates, and SANs.
"""

import ssl
import socket
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class CertInfo:
    """Certificate information result."""
    domain: str
    success: bool
    error: Optional[str] = None
    subject: Dict[str, str] = field(default_factory=dict)
    issuer: Dict[str, str] = field(default_factory=dict)
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    san_list: List[str] = field(default_factory=list)
    serial_number: Optional[str] = None
    version: Optional[int] = None


def get_certificate_info(domain: str, port: int = 443, timeout: float = 10.0) -> CertInfo:
    """
    Fetch and parse SSL/TLS certificate for a domain.

    Args:
        domain: Domain name (e.g., example.com).
        port: Port number (default 443).
        timeout: Connection timeout in seconds.

    Returns:
        CertInfo with subject, issuer, validity, SANs.
    """
    domain = domain.strip().lower()
    if not domain:
        return CertInfo(domain="", success=False, error="Empty domain")

    # Remove scheme if present
    if "://" in domain:
        domain = domain.split("://", 1)[1].split("/")[0]
    if ":" in domain:
        domain = domain.split(":")[0]

    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert_dict = ssock.getpeercert()

        if not cert_dict:
            return CertInfo(domain=domain, success=False, error="No certificate returned")

        def _parse_name(entries: list) -> Dict[str, str]:
            result = {}
            for item in entries or []:
                if item and len(item) >= 1:
                    attr, value = item[0]
                    result[attr] = value
            return result

        subject = _parse_name(cert_dict.get("subject"))
        issuer = _parse_name(cert_dict.get("issuer"))

        not_before = cert_dict.get("notBefore", "")
        not_after = cert_dict.get("notAfter", "")

        san_list = []
        for san_type, san_value in cert_dict.get("subjectAltName", []):
            if san_type == "DNS":
                san_list.append(san_value)

        return CertInfo(
            domain=domain,
            success=True,
            subject=subject,
            issuer=issuer,
            not_before=not_before,
            not_after=not_after,
            san_list=san_list,
        )
    except ssl.SSLError as e:
        return CertInfo(domain=domain, success=False, error=f"SSL error: {e}")
    except socket.timeout:
        return CertInfo(domain=domain, success=False, error="Connection timeout")
    except socket.gaierror as e:
        return CertInfo(domain=domain, success=False, error=f"DNS resolution failed: {e}")
    except Exception as e:
        return CertInfo(domain=domain, success=False, error=str(e))


def format_cert_report(info: CertInfo) -> str:
    """Format certificate info as readable report."""
    lines = [
        "=" * 50,
        "SSL/TLS CERTIFICATE INFO",
        "=" * 50,
        "",
        f"Domain: {info.domain}",
        "",
    ]
    if not info.success:
        lines.append(f"Error: {info.error}")
        lines.extend(["", "=" * 50])
        return "\n".join(lines)

    lines.append("Subject:")
    for k, v in info.subject.items():
        lines.append(f"  {k}: {v}")
    lines.append("")
    lines.append("Issuer:")
    for k, v in info.issuer.items():
        lines.append(f"  {k}: {v}")
    lines.append("")
    lines.append(f"Valid from: {info.not_before}")
    lines.append(f"Valid until: {info.not_after}")
    if info.san_list:
        lines.append("")
        lines.append("Subject Alternative Names:")
        for san in info.san_list[:10]:
            lines.append(f"  - {san}")
        if len(info.san_list) > 10:
            lines.append(f"  ... and {len(info.san_list) - 10} more")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)
