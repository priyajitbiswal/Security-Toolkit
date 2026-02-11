"""
QR Code Tool - Generate and decode QR codes.

Generate: Encode text/URL to QR image file.
Decode: Extract data from image, optionally validate URLs.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple, Union

# Generate
try:
    import qrcode
    HAS_QRCODE = True
except ImportError:
    HAS_QRCODE = False

# Decode (pyzbar needs libzbar DLL on Windows - may fail even if installed)
try:
    from pyzbar import pyzbar
    from PIL import Image
    HAS_PYZBAR = True
except Exception:
    HAS_PYZBAR = False


@dataclass
class DecodeResult:
    """Result of QR decode."""
    success: bool
    data: List[str] = field(default_factory=list)
    error: Optional[str] = None
    url_safe: Optional[bool] = None  # If data contains URL, was it safe?


def generate_qr(
    data: str,
    output_path: Union[str, Path],
    size: int = 10,
    border: int = 2,
) -> Tuple[bool, Optional[str]]:
    """
    Generate QR code from text and save to file.

    Args:
        data: Text or URL to encode.
        output_path: Path to save PNG image.
        size: Box size in pixels (default 10).
        border: Border thickness in boxes (default 2).

    Returns:
        (success, error_message). error_message is None on success.
    """
    if not HAS_QRCODE:
        return False, "qrcode not installed. Run: pip install qrcode[pil]"

    data = data.strip()
    if not data:
        return False, "No data to encode"

    try:
        qr = qrcode.QRCode(version=1, box_size=size, border=border)
        qr.add_data(data)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        img.save(path)
        return True, None
    except Exception as e:
        return False, str(e)


def decode_qr(
    image_path: Union[str, Path],
    validate_url: bool = False,
) -> DecodeResult:
    """
    Decode QR code from image file.

    Args:
        image_path: Path to image (PNG, JPG, etc.).
        validate_url: If True and decoded data is URL, check if safe.

    Returns:
        DecodeResult with extracted data.
    """
    if not HAS_PYZBAR:
        return DecodeResult(
            success=False,
            error="QR decode unavailable. Install: pip install pyzbar Pillow. On Windows, pyzbar may need libzbar DLL.",
        )

    path = Path(image_path)
    if not path.exists():
        return DecodeResult(success=False, error="File not found")
    if not path.is_file():
        return DecodeResult(success=False, error="Path is not a file")

    try:
        img = Image.open(path)
        decoded = pyzbar.decode(img)
        data_list = []
        for obj in decoded:
            data_list.append(obj.data.decode("utf-8", errors="replace"))

        if not data_list:
            return DecodeResult(success=False, error="No QR code found in image")

        url_safe = None
        if validate_url and data_list:
            for d in data_list:
                if d.startswith(("http://", "https://")):
                    try:
                        from url_analyzer import analyze_url
                        r = analyze_url(d)
                        url_safe = r.safe
                        break
                    except Exception:
                        pass

        return DecodeResult(
            success=True,
            data=data_list,
            url_safe=url_safe,
        )
    except Exception as e:
        return DecodeResult(success=False, error=str(e))


def format_qr_decode_report(result: DecodeResult, source: str) -> str:
    """Format decode result as readable report."""
    lines = [
        "=" * 50,
        "QR CODE DECODER",
        "=" * 50,
        "",
        f"Source: {source}",
        "",
    ]
    if not result.success:
        lines.append(f"Error: {result.error}")
        lines.extend(["", "=" * 50])
        return "\n".join(lines)

    lines.append("Decoded data:")
    for i, d in enumerate(result.data, 1):
        display = d[:80] + "..." if len(d) > 80 else d
        lines.append(f"  {i}. {display}")
    if result.url_safe is not None:
        lines.append("")
        if result.url_safe:
            lines.append("URL safety: Appears safe")
        else:
            lines.append("URL safety: WARNING - Suspicious or unsafe URL detected")
    lines.extend(["", "=" * 50])
    return "\n".join(lines)
