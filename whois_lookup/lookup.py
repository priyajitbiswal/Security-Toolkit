"""
WHOIS Lookup - Domain registration information.

Shows creation date, expiry, registrar, name servers.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, List, Optional

try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False


@dataclass
class WhoisResult:
    """Result of WHOIS lookup."""
    domain: str
    success: bool
    error: Optional[str] = None
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    updated_date: Optional[str] = None
    name_servers: List[str] = field(default_factory=list)
    raw_text: Optional[str] = None


def _format_date(d: Any) -> Optional[str]:
    """Format date for display."""
    if d is None:
        return None
    if isinstance(d, datetime):
        return d.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(d, list) and d:
        return _format_date(d[0])
    return str(d)


def lookup_domain(domain: str) -> WhoisResult:
    """
    Look up WHOIS information for a domain.

    Args:
        domain: Domain name (e.g., example.com).

    Returns:
        WhoisResult with registrar, dates, name servers.
    """
    domain = domain.strip().lower()
    if not domain:
        return WhoisResult(domain="", success=False, error="Empty domain")

    if "://" in domain:
        domain = domain.split("://", 1)[1].split("/")[0]
    if ":" in domain:
        domain = domain.split(":")[0]

    if not HAS_WHOIS:
        return WhoisResult(
            domain=domain,
            success=False,
            error="python-whois not installed. Run: pip install python-whois",
        )

    try:
        w = whois.whois(domain)
        if w is None:
            return WhoisResult(domain=domain, success=False, error="No WHOIS data returned")

        name_servers = []
        ns = getattr(w, "name_servers", None)
        if ns:
            name_servers = [str(n).lower() for n in (ns if isinstance(ns, list) else [ns])]

        return WhoisResult(
            domain=domain,
            success=True,
            registrar=getattr(w, "registrar", None) or None,
            creation_date=_format_date(getattr(w, "creation_date", None)),
            expiration_date=_format_date(getattr(w, "expiration_date", None)),
            updated_date=_format_date(getattr(w, "updated_date", None)),
            name_servers=name_servers[:10],
            raw_text=getattr(w, "text", None),
        )
    except Exception as e:
        return WhoisResult(domain=domain, success=False, error=str(e))


def format_whois_report(result: WhoisResult) -> str:
    """Format WHOIS result as readable report."""
    lines = [
        "=" * 50,
        "DOMAIN WHOIS LOOKUP",
        "=" * 50,
        "",
        f"Domain: {result.domain}",
        "",
    ]
    if not result.success:
        lines.append(f"Error: {result.error}")
        lines.extend(["", "=" * 50])
        return "\n".join(lines)

    if result.registrar:
        lines.append(f"Registrar: {result.registrar}")
    if result.creation_date:
        lines.append(f"Created: {result.creation_date}")
    if result.expiration_date:
        lines.append(f"Expires: {result.expiration_date}")
    if result.updated_date:
        lines.append(f"Updated: {result.updated_date}")
    if result.name_servers:
        lines.append("")
        lines.append("Name servers:")
        for ns in result.name_servers:
            lines.append(f"  - {ns}")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)
