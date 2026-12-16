"""Zero-dependency pure-Python PDF 1.4 report generator for CyberShield AI."""

from __future__ import annotations

import textwrap
from datetime import datetime, timezone
from typing import List


def _escape_pdf_text(value: str) -> str:
    """Escape characters special to PDF literal strings and ensure ASCII-safe output."""
    ascii_safe = value.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_report_lines(report: dict) -> List[tuple]:
    """Convert a scan report dict into styled (font_key, size, text) lines."""
    lines: List[tuple] = []
    lines.append(("B", 16, "CyberShield AI - Security Scan Report"))
    lines.append(("R", 9, f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"))
    lines.append(("R", 9, "-" * 86))

    scan_type = str(report.get("scan_type", "message")).upper()
    risk_score = report.get("risk_score", 0)
    risk_level = report.get("risk_level", "LOW RISK")
    lines.append(("B", 12, f"Scan Type: {scan_type}   |   Risk Score: {risk_score}/100 ({risk_level})"))

    if report.get("created_at"):
        lines.append(("R", 9, f"Recorded Timestamp: {report['created_at']}"))

    if scan_type == "APK":
        lines.append(("R", 10, f"File Name: {report.get('file_name', 'N/A')}"))
        lines.append(("R", 10, f"File Size: {report.get('file_size_display', 'N/A')}"))
        lines.append(("R", 10, f"File Type: {report.get('file_type', 'N/A')}"))
        lines.append(("R", 9, f"SHA-256: {report.get('sha256', 'N/A')}"))
        if report.get("package_hint"):
            lines.append(("R", 10, f"Package Identifier Hint: {report['package_hint']}"))
    else:
        preview = report.get("content_preview") or report.get("summary_notice") or ""
        if preview:
            lines.append(("B", 11, "Analyzed Summary / Preview:"))
            for wrapped in textwrap.wrap(str(preview), width=86):
                lines.append(("R", 10, wrapped))

    lines.append(("R", 8, ""))

    def add_section(title: str, items: List[str]) -> None:
        if not items:
            return
        lines.append(("B", 11, title))
        for item in items[:15]:
            for idx, wrapped in enumerate(textwrap.wrap(str(item), width=82)):
                prefix = "  * " if idx == 0 else "    "
                lines.append(("R", 10, prefix + wrapped))
        lines.append(("R", 8, ""))

    add_section("Detected Threat Categories:", report.get("detected_threats", []))
    add_section("Suspicious Keywords / Indicators:", report.get("suspicious_keywords", []))

    urls = report.get("suspicious_urls", [])
    if urls:
        url_lines = []
        for u in urls[:10]:
            flags = ", ".join(u.get("flags", [])) or "No heuristic flags"
            url_lines.append(f"{u.get('url', '')} [{flags}]")
        add_section("URL Inspection Details:", url_lines)

    perms = report.get("permissions", [])
    if perms:
        perm_lines = [f"{p.get('short_name')} ({p.get('severity')}): {p.get('description')}" for p in perms[:14]]
        add_section("Extracted Android Permissions:", perm_lines)

    add_section("Analysis Reasons:", report.get("reasons", []))
    add_section("Recommended Safety Actions:", report.get("recommended_actions", []))

    disclaimer = report.get("limitations_notice") or report.get("disclaimer") or (
        "Static heuristic analysis only. No automated scanner can guarantee a message, link, or file is completely safe."
    )
    add_section("Important Safety Disclaimer & Limitations:", [disclaimer])
    lines.append(("R", 9, "India Cyber Crime Helpline: 1930 (24x7)  |  Official Portal: https://cybercrime.gov.in"))
    return lines


def generate_scan_pdf(report: dict) -> bytes:
    """Build a valid multi-page PDF 1.4 document as raw bytes."""
    styled_lines = _build_report_lines(report)

    # Paginate lines onto Letter pages (612 x 792 pt)
    pages_lines: List[List[tuple]] = []
    current_page: List[tuple] = []
    y = 750
    for font_key, size, text in styled_lines:
        step = size + 5
        if y - step < 52:
            pages_lines.append(current_page)
            current_page = []
            y = 750
        current_page.append((font_key, size, y, text))
        y -= step
    if current_page:
        pages_lines.append(current_page)

    objects: List[bytes] = []

    # 1: Catalog, 2: Pages, 3: Helvetica, 4: Helvetica-Bold
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    page_obj_nums = []
    next_obj_num = 5
    page_objects: List[bytes] = []

    for page in pages_lines:
        content_ops = ["BT"]
        for font_key, size, line_y, text in page:
            font_ref = "/F2" if font_key == "B" else "/F1"
            content_ops.append(f"{font_ref} {size} Tf")
            content_ops.append(f"1 0 0 1 48 {line_y} Tm ({_escape_pdf_text(text)}) Tj")
        content_ops.append("ET")
        stream_bytes = "\n".join(content_ops).encode("latin-1", errors="replace")

        content_num = next_obj_num
        page_num = next_obj_num + 1
        next_obj_num += 2
        page_obj_nums.append(page_num)

        page_objects.append(
            f"{content_num} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )
        page_objects.append(
            f"{page_num} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_num} 0 R >>\nendobj\n".encode("ascii")
        )

    kids_str = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_nums)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
    objects.extend(page_objects)

    pdf_parts = [b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"]
    offsets = [0]
    current_offset = len(pdf_parts[0])

    for obj in objects:
        offsets.append(current_offset)
        pdf_parts.append(obj)
        current_offset += len(obj)

    xref_start = current_offset
    xref_lines = [f"xref\n0 {len(offsets)}\n", "0000000000 65535 f \n"]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n")
    pdf_parts.append("".join(xref_lines).encode("ascii"))
    pdf_parts.append(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF\n".encode("ascii")
    )
    return b"".join(pdf_parts)
