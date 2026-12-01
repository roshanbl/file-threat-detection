import math
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import settings

SUSPICIOUS_PE_APIS = {
    "VirtualAlloc",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "IsDebuggerPresent",
    "SetWindowsHookExA",
}


@dataclass
class Indicator:
    category: str
    severity: str
    indicator: str
    description: str
    score_impact: int


@dataclass
class StaticAnalysisResult:
    metadata: dict[str, Any] = field(default_factory=dict)
    indicators: list[Indicator] = field(default_factory=list)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def analyze_pe(data: bytes, res: StaticAnalysisResult) -> None:
    if len(data) < 64 or data[:2] != b"MZ":
        res.indicators.append(
            Indicator("STATIC", "MEDIUM", "malformed_pe_header", "File has MZ signature but truncated DOS header.", 20)
        )
        return

    pe_offset = struct.unpack_from("<I", data, 60)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        res.indicators.append(
            Indicator("STATIC", "MEDIUM", "invalid_pe_signature", "Missing or corrupt PE\\0\\0 header.", 20)
        )
        return

    machine, num_sections, timestamp, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", data, pe_offset + 4)
    res.metadata["pe"] = {
        "machine": hex(machine),
        "sections": num_sections,
        "characteristics": hex(chars),
        "is_dll": bool(chars & 0x2000),
    }

    sec_offset = pe_offset + 24 + opt_size
    high_entropy_sections: list[str] = []
    if sec_offset > 0 and num_sections <= 64:
        for i in range(num_sections):
            off = sec_offset + i * 40
            if off + 40 > len(data):
                break
            sec_name = data[off : off + 8].rstrip(b"\x00").decode("ascii", errors="replace")
            raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
            if raw_size > 0 and raw_ptr + raw_size <= len(data):
                ent = shannon_entropy(data[raw_ptr : raw_ptr + raw_size])
                if ent >= 7.2:
                    high_entropy_sections.append(f"{sec_name}({ent})")

    if high_entropy_sections:
        res.metadata["pe"]["high_entropy_sections"] = high_entropy_sections
        res.indicators.append(
            Indicator(
                "STATIC",
                "MEDIUM",
                "pe_high_entropy_section",
                f"High-entropy PE sections detected (possible packing/encryption): {', '.join(high_entropy_sections)}.",
                20,
            )
        )

    # Scan ASCII/UTF-16LE strings for suspicious Win32 API imports
    found_apis = []
    for api in sorted(SUSPICIOUS_PE_APIS):
        if api.encode("ascii") in data or api.encode("utf-16le") in data:
            found_apis.append(api)

    if found_apis:
        res.metadata["pe"]["suspicious_apis"] = found_apis
        if len(found_apis) >= 3:
            res.indicators.append(
                Indicator(
                    "STATIC",
                    "HIGH",
                    "pe_suspicious_api_cluster",
                    f"PE references multiple high-risk Win32 APIs: {', '.join(found_apis[:8])}.",
                    30,
                )
            )
        else:
            res.indicators.append(
                Indicator(
                    "STATIC",
                    "LOW",
                    "pe_notable_apis",
                    f"PE references notable system APIs: {', '.join(found_apis)}.",
                    10,
                )
            )


def analyze_pdf(data: bytes, res: StaticAnalysisResult) -> None:
    text = data.decode("latin-1", errors="ignore")
    markers = {
        "/JavaScript": 20,
        "/JS": 20,
        "/OpenAction": 20,
        "/AA": 15,
        "/Launch": 30,
        "/EmbeddedFile": 15,
        "/RichMedia": 15,
    }
    found = [k for k in markers if k in text]
    res.metadata["pdf"] = {
        "header": text[:16].splitlines()[0] if text else "",
        "active_tags": found,
    }
    if not text.rstrip().endswith("%%EOF") and "%%EOF" not in text[-1024:]:
        res.indicators.append(
            Indicator("STATIC", "LOW", "pdf_missing_eof", "PDF lacks a standard %%EOF trailer (possibly malformed).", 10)
        )
    if "/Launch" in found:
        res.indicators.append(
            Indicator("HEURISTIC", "HIGH", "pdf_launch_action", "PDF contains /Launch action capable of executing commands.", 30)
        )
    if ("/JavaScript" in found or "/JS" in found) and ("/OpenAction" in found or "/AA" in found):
        res.indicators.append(
            Indicator(
                "HEURISTIC",
                "HIGH",
                "pdf_auto_javascript",
                "PDF combines embedded JavaScript with automatic trigger (/OpenAction or /AA).",
                35,
            )
        )
    elif "/JavaScript" in found or "/JS" in found:
        res.indicators.append(
            Indicator("STATIC", "MEDIUM", "pdf_javascript", "PDF contains embedded JavaScript (/JS or /JavaScript).", 20)
        )


def analyze_zip_container(file_source: Path | bytes, res: StaticAnalysisResult) -> None:
    import io
    src: Any = io.BytesIO(file_source) if isinstance(file_source, (bytes, bytearray)) else file_source
    try:
        with zipfile.ZipFile(src, "r") as zf:
            infos = zf.infolist()
            total_uncompressed = sum(i.file_size for i in infos)
            total_compressed = sum(max(i.compress_size, 1) for i in infos)
            ratio = round(total_uncompressed / max(total_compressed, 1), 2)

            res.metadata["archive"] = {
                "entry_count": len(infos),
                "total_uncompressed_bytes": total_uncompressed,
                "compression_ratio": ratio,
                "entries_sample": [i.filename for i in infos[:15]],
            }

            # ZIP bomb checks (without extracting!)
            if (
                len(infos) > settings.max_zip_entries
                or total_uncompressed > settings.max_zip_uncompressed_bytes
                or (total_uncompressed > 1024 * 1024 and ratio > settings.max_zip_ratio)
            ):
                res.indicators.append(
                    Indicator(
                        "HEURISTIC",
                        "CRITICAL",
                        "zip_bomb_detected",
                        f"Archive triggers ZIP bomb protection (entries={len(infos)}, uncompressed={total_uncompressed}B, ratio={ratio}x).",
                        70,
                    )
                )

            # Path traversal inside archive
            traversal = [i.filename for i in infos if ".." in Path(i.filename).parts or i.filename.startswith(("/", "\\"))]
            if traversal:
                res.indicators.append(
                    Indicator(
                        "STATIC",
                        "HIGH",
                        "zip_path_traversal",
                        f"Archive contains path traversal entries: {', '.join(traversal[:5])}.",
                        35,
                    )
                )

            # Office VBA macro detection
            if any(i.filename.lower().endswith("vbaproject.bin") for i in infos):
                res.indicators.append(
                    Indicator(
                        "HEURISTIC",
                        "HIGH",
                        "office_vba_macro",
                        "Office document contains embedded VBA macro binary (vbaProject.bin).",
                        35,
                    )
                )

            # Executable inside archive
            execs = [i.filename for i in infos if Path(i.filename).suffix.lower() in {".exe", ".dll", ".bat", ".ps1", ".vbs", ".scr"}]
            if execs:
                res.indicators.append(
                    Indicator(
                        "STATIC",
                        "MEDIUM",
                        "archive_contains_executables",
                        f"Archive contains executable/script files: {', '.join(execs[:5])}.",
                        20,
                    )
                )
    except zipfile.BadZipFile:
        res.indicators.append(
            Indicator("STATIC", "MEDIUM", "malformed_zip", "Archive has ZIP magic bytes but failed central directory parsing.", 25)
        )


def analyze_script_or_text(data: bytes, detected_type: str, res: StaticAnalysisResult) -> None:
    text = data.decode("utf-8", errors="ignore")
    res.metadata["text"] = {
        "line_count": len(text.splitlines()),
        "char_count": len(text),
    }

    rules: list[tuple[str, str, str, int, str]] = [
        (r"(?i)-EncodedCommand|\s-enc\s", "HIGH", "ps_encoded_command", 30, "PowerShell encoded command flag detected."),
        (r"(?i)Invoke-Expression|\bIEX\b", "MEDIUM", "ps_iex", 20, "Dynamic PowerShell expression evaluation (IEX)."),
        (r"(?i)DownloadString|Invoke-WebRequest", "MEDIUM", "script_network_download", 15, "Script contains network download primitive."),
        (r"(?i)\beval\s*\(|new\s+Function\s*\(", "MEDIUM", "js_dynamic_eval", 15, "Dynamic code execution call (eval / Function)."),
        (r"(?i)WScript\.Shell|ActiveXObject", "HIGH", "js_wsh_activex", 25, "Windows Script Host / ActiveX execution object."),
        (r"(?i)vssadmin\s+delete\s+shadows|certutil\s+-urlcache", "HIGH", "lolbin_abuse", 35, "Living-off-the-land binary abuse command."),
        (r"b64decode\s*\(", "LOW", "py_base64_decode", 10, "Base64 decoding routine."),
        (r"subprocess\.(Popen|run|call)|os\.system\(", "LOW", "py_process_spawn", 10, "OS command execution routine."),
    ]
    matched_ids: set[str] = set()
    for pattern, sev, ind_id, score, desc in rules:
        if re.search(pattern, text):
            matched_ids.add(ind_id)
            res.indicators.append(Indicator("STATIC", sev, ind_id, desc, score))

    # Heuristic combination: download + execution
    if "script_network_download" in matched_ids and (
        "ps_iex" in matched_ids or "ps_encoded_command" in matched_ids or "py_process_spawn" in matched_ids
    ):
        res.indicators.append(
            Indicator(
                "HEURISTIC",
                "HIGH",
                "dropper_pattern",
                "Combines remote payload retrieval with dynamic command/code execution.",
                25,
            )
        )


def analyze_media(data: bytes, detected_type: str, res: StaticAnalysisResult) -> None:
    res.metadata["media"] = {"format": detected_type, "size_bytes": len(data)}
    if detected_type == "SVG":
        text = data.decode("utf-8", errors="ignore")
        if re.search(r"(?i)<script\b|javascript:|on(load|error|click)\s*=", text):
            res.indicators.append(
                Indicator(
                    "HEURISTIC",
                    "HIGH",
                    "svg_active_script",
                    "SVG image contains embedded <script> or inline event handler.",
                    35,
                )
            )
        return

    # Check for polyglot / appended executable or script markers inside image/video bytes
    tail = data[64:]
    if b"<?php" in tail.lower() or b"<script" in tail.lower():
        res.indicators.append(
            Indicator(
                "HEURISTIC",
                "HIGH",
                "media_embedded_script",
                f"{detected_type} media file contains embedded <script> or <?php payload markers.",
                35,
            )
        )
    if detected_type == "PNG":
        iend = data.find(b"IEND")
        if iend != -1 and len(data) - (iend + 8) > 64:
            trailing = data[iend + 8 :]
            if trailing.startswith((b"MZ", b"PK\x03\x04", b"\x7fELF")):
                res.indicators.append(
                    Indicator(
                        "HEURISTIC",
                        "HIGH",
                        "png_appended_payload",
                        "PNG image has an appended executable or archive after the IEND chunk.",
                        40,
                    )
                )


def run_static_analysis(
    file_path: Path | None,
    detected_type: str,
    extension_mismatch: bool,
    data: bytes | None = None,
) -> StaticAnalysisResult:
    if data is None:
        if file_path is None:
            raise ValueError("Either file_path or data must be provided.")
        data = file_path.read_bytes()
    res = StaticAnalysisResult()
    res.metadata["entropy"] = shannon_entropy(data)

    if extension_mismatch:
        res.indicators.append(
            Indicator(
                "STATIC",
                "HIGH",
                "extension_mismatch",
                f"File extension does not match actual content type ({detected_type}).",
                30,
            )
        )

    if res.metadata["entropy"] >= 7.5 and detected_type in {"EXE", "DLL", "TXT", "JS", "PY", "PS1", "BAT"}:
        res.indicators.append(
            Indicator(
                "HEURISTIC",
                "MEDIUM",
                "high_overall_entropy",
                f"Elevated Shannon entropy ({res.metadata['entropy']}) may indicate obfuscation or packing.",
                15,
            )
        )

    if detected_type in {"EXE", "DLL"}:
        analyze_pe(data, res)
    elif detected_type == "PDF":
        analyze_pdf(data, res)
    elif detected_type in {"ZIP", "DOCX", "XLSX"}:
        analyze_zip_container(data, res)
    elif detected_type in {"PNG", "JPEG", "GIF", "WEBP", "BMP", "TIFF", "ICO", "AVIF", "SVG", "MP4", "MOV", "MKV", "WEBM", "AVI", "FLV", "WMV", "MPEG", "MP3", "WAV"}:
        analyze_media(data, detected_type, res)
    elif detected_type in {"JS", "PY", "BAT", "PS1", "TXT"}:
        analyze_script_or_text(data, detected_type, res)
    elif detected_type == "UNKNOWN":
        res.indicators.append(
            Indicator(
                "STATIC",
                "LOW",
                "unknown_binary_format",
                "File format could not be matched to a known safe or supported signature.",
                10,
            )
        )

    return res
