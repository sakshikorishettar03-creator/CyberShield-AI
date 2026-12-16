"""Safe, non-executing static APK inspection module for CyberShield AI."""

from __future__ import annotations

import hashlib
import os
import re
import struct
import zipfile
from typing import Dict, List, Tuple

from scanner.engine import classify_risk_level

# Permission catalog: permission suffix -> (severity, risk_points, explanation)
DANGEROUS_PERMISSIONS: Dict[str, Tuple[str, int, str]] = {
    "BIND_ACCESSIBILITY_SERVICE": (
        "CRITICAL",
        24,
        "Can read everything on your screen and simulate taps—heavily abused by banking trojans and remote-control spyware.",
    ),
    "BIND_DEVICE_ADMIN": (
        "CRITICAL",
        22,
        "Grants device administrator control, making the app very difficult to uninstall.",
    ),
    "REQUEST_INSTALL_PACKAGES": (
        "CRITICAL",
        20,
        "Allows the app to silently prompt or install other APK payloads (dropper behavior).",
    ),
    "SYSTEM_ALERT_WINDOW": (
        "HIGH",
        16,
        "Can draw invisible or fake overlays on top of banking apps to steal PINs and passwords.",
    ),
    "READ_SMS": (
        "HIGH",
        16,
        "Can read incoming SMS messages, including bank OTPs and verification codes.",
    ),
    "RECEIVE_SMS": (
        "HIGH",
        16,
        "Intercepts incoming SMS alerts and banking OTPs in real time.",
    ),
    "SEND_SMS": (
        "HIGH",
        16,
        "Can send SMS messages without user interaction (premium-SMS fraud or worm spreading).",
    ),
    "READ_CALL_LOG": (
        "HIGH",
        12,
        "Reads complete call history for surveillance or social-engineering profiling.",
    ),
    "PROCESS_OUTGOING_CALLS": (
        "HIGH",
        12,
        "Can monitor, redirect, or block outgoing phone calls.",
    ),
    "RECORD_AUDIO": (
        "HIGH",
        14,
        "Allows microphone recording, enabling covert eavesdropping.",
    ),
    "CAMERA": (
        "SENSITIVE",
        9,
        "Grants camera access; dangerous if requested by an app that has no photo/video purpose.",
    ),
    "ACCESS_FINE_LOCATION": (
        "SENSITIVE",
        9,
        "Tracks precise GPS location continuously.",
    ),
    "ACCESS_BACKGROUND_LOCATION": (
        "HIGH",
        14,
        "Tracks GPS location even when the app is closed.",
    ),
    "READ_CONTACTS": (
        "SENSITIVE",
        10,
        "Accesses your entire contact list—abused by predatory loan and extortion apps for harassment.",
    ),
    "READ_PHONE_STATE": (
        "SENSITIVE",
        8,
        "Reads device identifiers, SIM/IMEI metadata, and phone call status.",
    ),
    "READ_EXTERNAL_STORAGE": (
        "SENSITIVE",
        6,
        "Reads files, photos, and documents stored on device storage.",
    ),
    "WRITE_EXTERNAL_STORAGE": (
        "SENSITIVE",
        7,
        "Modifies or writes files onto shared storage.",
    ),
    "MANAGE_EXTERNAL_STORAGE": (
        "HIGH",
        14,
        "Broad access to all files across the device storage.",
    ),
    "QUERY_ALL_PACKAGES": (
        "SENSITIVE",
        9,
        "Lists all installed apps (used to target specific banking/UPI apps).",
    ),
    "RECEIVE_BOOT_COMPLETED": (
        "SENSITIVE",
        6,
        "Automatically starts background services every time the phone reboots.",
    ),
    "GET_ACCOUNTS": (
        "SENSITIVE",
        6,
        "Enumerates Google and email accounts signed in on the device.",
    ),
}

SUSPICIOUS_EMBEDDED_EXTENSIONS = (".exe", ".sh", ".bat", ".ps1", ".vbs", ".apk", ".jar", ".elf")
MAX_MANIFEST_UNCOMPRESSED_BYTES = 10 * 1024 * 1024  # 10 MB safety limit against zip bombs


def compute_sha256(file_path: str) -> str:
    """Compute SHA-256 hex digest using buffered streaming."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def format_file_size(num_bytes: int) -> str:
    """Format byte size into human-readable string."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.2f} KB ({num_bytes:,} bytes)"
    return f"{num_bytes / (1024 * 1024):.2f} MB ({num_bytes:,} bytes)"


def _decode_length8(data: bytes, offset: int) -> Tuple[int, int]:
    val = data[offset]
    offset += 1
    if val & 0x80:
        val = ((val & 0x7F) << 8) | data[offset]
        offset += 1
    return val, offset


def _decode_length16(data: bytes, offset: int) -> Tuple[int, int]:
    val = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if val & 0x8000:
        low = struct.unpack_from("<H", data, offset)[0]
        offset += 2
        val = ((val & 0x7FFF) << 16) | low
    return val, offset


def parse_axml_strings(raw_manifest: bytes) -> List[str]:
    """Extract strings safely from Android Binary XML (AXML) or plain XML manifest."""
    if not raw_manifest:
        return []

    # Fallback for plain-text XML manifests
    stripped = raw_manifest.lstrip()
    if stripped.startswith(b"<"):
        try:
            text = raw_manifest.decode("utf-8", errors="ignore")
            return re.findall(r"[A-Za-z0-9_.$:-]{3,}", text)
        except Exception:
            return []

    if len(raw_manifest) < 16:
        return []

    magic_type, header_size, _file_size = struct.unpack_from("<HHI", raw_manifest, 0)
    # RES_XML_TYPE == 0x0003
    if magic_type != 0x0003:
        return []

    pos = header_size
    strings: List[str] = []

    while pos + 8 <= len(raw_manifest):
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", raw_manifest, pos)
        if chunk_size < 8 or pos + chunk_size > len(raw_manifest):
            break

        # RES_STRING_POOL_TYPE == 0x0001
        if chunk_type == 0x0001 and chunk_header_size >= 28:
            string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
                "<IIIII", raw_manifest, pos + 8
            )
            is_utf8 = bool(flags & 0x00000100)
            offsets_base = pos + chunk_header_size
            pool_base = pos + strings_start

            max_count = min(string_count, 20000)
            for idx in range(max_count):
                off_pos = offsets_base + idx * 4
                if off_pos + 4 > pos + chunk_size:
                    break
                str_rel = struct.unpack_from("<I", raw_manifest, off_pos)[0]
                str_pos = pool_base + str_rel
                if str_pos >= pos + chunk_size:
                    continue
                try:
                    if is_utf8:
                        _char_len, p2 = _decode_length8(raw_manifest, str_pos)
                        byte_len, p3 = _decode_length8(raw_manifest, p2)
                        end_p = min(p3 + byte_len, pos + chunk_size)
                        s = raw_manifest[p3:end_p].decode("utf-8", errors="ignore")
                    else:
                        char_len, p2 = _decode_length16(raw_manifest, str_pos)
                        end_p = min(p2 + char_len * 2, pos + chunk_size)
                        s = raw_manifest[p2:end_p].decode("utf-16le", errors="ignore")
                    if s:
                        strings.append(s)
                except Exception:
                    continue
            break

        pos += chunk_size

    return strings


def inspect_apk_file(file_path: str, original_filename: str) -> dict:
    """Safely inspect an uploaded APK file statically without ever executing it."""
    if not os.path.isfile(file_path):
        raise ValueError("Uploaded file could not be accessed.")

    size_bytes = os.path.getsize(file_path)
    sha256_hash = compute_sha256(file_path)

    with open(file_path, "rb") as f:
        magic = f.read(4)

    is_zip_magic = magic[:2] == b"PK"
    file_type_label = "Android Package Archive (ZIP/APK)" if is_zip_magic else "Non-APK / Unknown Binary (Invalid ZIP Signature)"

    reasons: List[str] = []
    warnings: List[str] = []
    extracted_permissions: List[dict] = []
    package_hint = "Unknown"
    manifest_present = False
    dex_count = 0
    native_libs: List[str] = []
    embedded_suspicious_files: List[str] = []
    has_signature = False
    entry_count = 0
    score = 0

    if not is_zip_magic:
        score = 65
        reasons.append("File does not have a valid ZIP/APK magic header ('PK') despite having an .apk extension—possible disguised executable or corrupted file.")
        warnings.append("File type mismatch detected: fake or malformed APK container.")
    else:
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                infos = zf.infolist()
                entry_count = len(infos)

                for info in infos:
                    name = info.filename
                    lower = name.lower()

                    if lower == "androidmanifest.xml":
                        manifest_present = True
                        if info.file_size <= MAX_MANIFEST_UNCOMPRESSED_BYTES:
                            raw_manifest = zf.read(name)
                            strings = parse_axml_strings(raw_manifest)
                            seen_perms = set()
                            for s in strings:
                                if s.startswith("android.permission."):
                                    perm_short = s.split(".")[-1].strip()
                                    if perm_short and perm_short not in seen_perms:
                                        seen_perms.add(perm_short)
                                        meta = DANGEROUS_PERMISSIONS.get(perm_short)
                                        if meta:
                                            sev, pts, desc = meta
                                            extracted_permissions.append({
                                                "permission": s,
                                                "short_name": perm_short,
                                                "severity": sev,
                                                "points": pts,
                                                "description": desc,
                                            })
                                        else:
                                            extracted_permissions.append({
                                                "permission": s,
                                                "short_name": perm_short,
                                                "severity": "STANDARD",
                                                "points": 0,
                                                "description": "Standard Android application permission.",
                                            })
                                elif (
                                    package_hint == "Unknown"
                                    and "." in s
                                    and not s.startswith(("android.", "http", "res/", "META-INF"))
                                    and re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+){1,5}", s)
                                ):
                                    package_hint = s

                    if lower.startswith("classes") and lower.endswith(".dex"):
                        dex_count += 1

                    if lower.startswith("lib/") and lower.endswith(".so"):
                        native_libs.append(name)

                    if lower.startswith("meta-inf/") and lower.endswith((".rsa", ".dsa", ".ec", ".sf")):
                        has_signature = True

                    if any(lower.endswith(ext) for ext in SUSPICIOUS_EMBEDDED_EXTENSIONS) and not lower.endswith(".dex"):
                        if lower != "androidmanifest.xml":
                            embedded_suspicious_files.append(name)

        except zipfile.BadZipFile:
            score = 62
            reasons.append("Archive structure is corrupted or invalid (BadZipFile), which can indicate tampering or a disguised payload.")
            warnings.append("Corrupted APK archive cannot be parsed cleanly.")

    # Calculate educational static risk score
    if is_zip_magic:
        if not manifest_present:
            score += 28
            reasons.append("Missing AndroidManifest.xml—not a standard Android application package.")
            warnings.append("Missing AndroidManifest.xml.")

        if not has_signature:
            score += 15
            reasons.append("No APK v1 META-INF signing certificate files detected (note: modern APKs may use APK Signature Scheme v2/v3 outside META-INF).")

        if embedded_suspicious_files:
            score += 28
            reasons.append(
                f"Contains embedded script/executable/nested package files ({', '.join(embedded_suspicious_files[:4])}), a common malware dropper indicator."
            )
            warnings.append("Embedded executable or nested package detected inside APK assets/resources.")

        # Sort permissions by severity
        sev_rank = {"CRITICAL": 0, "HIGH": 1, "SENSITIVE": 2, "STANDARD": 3}
        extracted_permissions.sort(key=lambda p: (sev_rank.get(p["severity"], 9), p["short_name"]))

        perm_points = sum(p["points"] for p in extracted_permissions)
        score += min(perm_points, 65)

        critical_or_high = [p["short_name"] for p in extracted_permissions if p["severity"] in ("CRITICAL", "HIGH")]
        if critical_or_high:
            reasons.append(
                f"Requests {len(critical_or_high)} high-risk/critical permission(s): {', '.join(critical_or_high[:6])}."
            )

        perm_set = {p["short_name"] for p in extracted_permissions}
        if ({"READ_SMS", "RECEIVE_SMS"} & perm_set) and (
            {"SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE", "REQUEST_INSTALL_PACKAGES"} & perm_set
        ):
            score += 18
            warnings.append(
                "EXCESSIVE PERMISSION COMBINATION: Combines SMS/OTP reading with overlay, accessibility, or package installation—a classic banking trojan/spyware pattern."
            )
            reasons.append("Dangerous combination of SMS interception and system-level control/overlay permissions.")

        if len(critical_or_high) >= 4:
            warnings.append("Requests an excessive number of privileged permissions compared to typical utility apps.")

        if not reasons:
            reasons.append(
                "No high-risk permissions or structural anomalies were flagged during static manifest inspection. "
                "However, static inspection does not execute code or scan DEX bytecode against malware signatures."
            )

    risk_score = max(0, min(100, int(round(score))))
    risk_level = classify_risk_level(risk_score)

    recommended_actions = [
        "Never install APK files sent via WhatsApp, SMS, Telegram, or unknown websites—use Google Play Store or verified official stores.",
        "Review requested permissions carefully before installation; reject calculator/wallpaper/utility apps asking for SMS, Contacts, Accessibility, or Overlay access.",
        "Keep Google Play Protect enabled in Android Settings to continuously verify installed applications.",
    ]
    if risk_level in ("MEDIUM RISK", "HIGH RISK"):
        recommended_actions.insert(
            0,
            "Do NOT install this APK on your device without verifying its developer and scanning it with an updated multi-engine threat intelligence scanner.",
        )

    return {
        "scan_type": "apk",
        "file_name": original_filename,
        "file_size_bytes": size_bytes,
        "file_size_display": format_file_size(size_bytes),
        "file_type": file_type_label,
        "sha256": sha256_hash,
        "package_hint": package_hint,
        "risk_score": risk_score,
        "risk_percentage": f"{risk_score}%",
        "risk_level": risk_level,
        "structure": {
            "valid_zip": is_zip_magic,
            "manifest_present": manifest_present,
            "dex_count": dex_count,
            "native_libs_count": len(native_libs),
            "meta_inf_signature_present": has_signature,
            "zip_entries_count": entry_count,
            "embedded_suspicious_files": embedded_suspicious_files[:10],
        },
        "permissions": extracted_permissions,
        "dangerous_permission_count": sum(1 for p in extracted_permissions if p["severity"] in ("CRITICAL", "HIGH")),
        "warnings": warnings,
        "reasons": reasons,
        "recommended_actions": recommended_actions,
        "limitations_notice": (
            "Static Educational Inspection Only: CyberShield AI never executes uploaded APK files and does not include "
            "a live antivirus signature database or dynamic sandbox. This report analyzes archive structure, SHA-256 hash, "
            "and AndroidManifest.xml permissions. A low score does NOT guarantee an APK is malware-free."
        ),
    }
