"""
IP Geolocation - Look up IP address location.

Uses ip-api.com (free, no key). Rate limit: 45 requests/minute.
Privacy note: Only use for IPs you have a legitimate reason to look up.
"""

from dataclasses import dataclass, field
from typing import Optional

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


@dataclass
class IpGeoResult:
    """Result of IP geolocation lookup."""
    ip: str
    success: bool
    error: Optional[str] = None
    country: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    isp: Optional[str] = None
    org: Optional[str] = None
    lat: Optional[float] = None
    lon: Optional[float] = None
    timezone: Optional[str] = None


def lookup_ip(ip: str, timeout: float = 10.0) -> IpGeoResult:
    """
    Look up geolocation for an IP address.

    Uses ip-api.com (free, no API key). Rate limit: 45/min.

    Args:
        ip: IP address (IPv4 or IPv6).
        timeout: Request timeout in seconds.

    Returns:
        IpGeoResult with country, city, ISP, etc.
    """
    ip = ip.strip()
    if not ip:
        return IpGeoResult(ip="", success=False, error="Empty IP address")

    if not HAS_REQUESTS:
        return IpGeoResult(
            ip=ip,
            success=False,
            error="requests not installed. Run: pip install requests",
        )

    # Skip localhost/private
    if ip in ("127.0.0.1", "::1", "localhost"):
        return IpGeoResult(
            ip=ip,
            success=True,
            country="Local",
            region="",
            city="Localhost",
            isp="Loopback",
        )

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,lat,lon,timezone"
        resp = requests.get(url, timeout=timeout)
        data = resp.json()

        if data.get("status") != "success":
            return IpGeoResult(ip=ip, success=False, error=data.get("message", "Lookup failed"))

        return IpGeoResult(
            ip=ip,
            success=True,
            country=data.get("country"),
            region=data.get("regionName"),
            city=data.get("city"),
            isp=data.get("isp"),
            org=data.get("org"),
            lat=data.get("lat"),
            lon=data.get("lon"),
            timezone=data.get("timezone"),
        )
    except requests.RequestException as e:
        return IpGeoResult(ip=ip, success=False, error=str(e))
    except Exception as e:
        return IpGeoResult(ip=ip, success=False, error=str(e))


def format_ip_report(result: IpGeoResult) -> str:
    """Format IP geolocation result as readable report."""
    lines = [
        "=" * 50,
        "IP GEOLOCATION",
        "=" * 50,
        "",
        f"IP: {result.ip}",
        "",
    ]
    if not result.success:
        lines.append(f"Error: {result.error}")
        lines.extend(["", "=" * 50])
        return "\n".join(lines)

    lines.append("Privacy: Only look up IPs you have a legitimate reason to query.")
    lines.append("")
    if result.country:
        lines.append(f"Country: {result.country}")
    if result.region:
        lines.append(f"Region: {result.region}")
    if result.city:
        lines.append(f"City: {result.city}")
    if result.isp:
        lines.append(f"ISP: {result.isp}")
    if result.org:
        lines.append(f"Org: {result.org}")
    if result.lat is not None and result.lon is not None:
        lines.append(f"Coordinates: {result.lat}, {result.lon}")
    if result.timezone:
        lines.append(f"Timezone: {result.timezone}")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)
