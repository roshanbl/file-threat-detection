import os
import re
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path

SUPPORTED_EXTENSIONS = {
    ".exe", ".dll", ".pdf", ".zip", ".docx", ".xlsx",
    ".js", ".py", ".bat", ".ps1", ".txt",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico", ".tiff", ".avif",
    ".mp4", ".mov", ".mkv", ".webm", ".avi", ".flv", ".wmv", ".m4v", ".mpeg", ".mpg",
    ".rar", ".7z", ".gz", ".mp3", ".wav",
}

BINARY_MAGIC_TYPES = {"EXE", "DLL", "PDF", "ZIP", "DOCX", "XLSX"}


@dataclass
class ValidatedFile:
    file_id: str
    original_filename: str
    sanitized_filename: str
    extension: str
    detected_type: str
    mime_type: str
    file_size: int
    extension_mismatch: bool
    temp_path: Path
    raw_bytes: bytes


def sanitize_filename(filename: str) -> str:
    base = os.path.basename(filename or "unnamed.bin")
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return cleaned or "unnamed.bin"


def detect_pe_kind(data: bytes) -> str | None:
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    pe_offset = int.from_bytes(data[60:64], "little", signed=False)
    if pe_offset <= 0 or pe_offset + 24 > len(data):
        return "EXE"
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return "EXE"
    characteristics = int.from_bytes(data[pe_offset + 22 : pe_offset + 24], "little", signed=False)
    # IMAGE_FILE_DLL = 0x2000
    return "DLL" if (characteristics & 0x2000) else "EXE"


def detect_zip_subtype_bytes(data: bytes) -> tuple[str, str]:
    import io
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = zf.namelist()
            if any(n.startswith("word/") for n in names) and "[Content_Types].xml" in names:
                return "DOCX", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            if any(n.startswith("xl/") for n in names) and "[Content_Types].xml" in names:
                return "XLSX", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    except zipfile.BadZipFile:
        return "ZIP", "application/zip"
    return "ZIP", "application/zip"


def is_mostly_text(sample: bytes) -> bool:
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
        return (printable / len(sample)) > 0.85


def detect_media_type(head: bytes, ext: str) -> tuple[str, str, set[str]] | None:
    # Images
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG", "image/png", {".png"}
    if head.startswith(b"\xff\xd8\xff"):
        return "JPEG", "image/jpeg", {".jpg", ".jpeg"}
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "GIF", "image/gif", {".gif"}
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "WEBP", "image/webp", {".webp"}
    if head.startswith(b"BM"):
        return "BMP", "image/bmp", {".bmp"}
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF", "image/tiff", {".tif", ".tiff"}
    if head.startswith(b"\x00\x00\x01\x00"):
        return "ICO", "image/x-icon", {".ico"}

    # Videos & Audio
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"avif", b"avis"):
            return "AVIF", "image/avif", {".avif"}
        if brand in (b"qt  ",):
            return "MOV", "video/quicktime", {".mov"}
        return "MP4", "video/mp4", {".mp4", ".m4v", ".mov"}
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        if b"webm" in head[:64].lower():
            return "WEBM", "video/webm", {".webm"}
        return "MKV", "video/x-matroska", {".mkv", ".webm"}
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        return "AVI", "video/x-msvideo", {".avi"}
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "WAV", "audio/wav", {".wav"}
    if head.startswith(b"FLV\x01"):
        return "FLV", "video/x-flv", {".flv"}
    if head.startswith(b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"):
        return "WMV", "video/x-ms-wmv", {".wmv", ".asf"}
    if head.startswith((b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3")):
        return "MPEG", "video/mpeg", {".mpg", ".mpeg"}
    if head.startswith((b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")):
        return "MP3", "audio/mpeg", {".mp3"}

    # Other common archives & binaries
    if head.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "RAR", "application/vnd.rar", {".rar"}
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7Z", "application/x-7z-compressed", {".7z"}
    if head.startswith(b"\x1f\x8b"):
        return "GZIP", "application/gzip", {".gz", ".tgz"}
    if head.startswith(b"\x7fELF"):
        return "ELF", "application/x-elf", {"", ".elf", ".bin", ".so", ".out"}

    return None


def detect_file_type_bytes(data: bytes, ext: str) -> tuple[str, str, bool]:
    head = data[:8192]

    if len(head) == 0:
        return "TXT" if ext == ".txt" else "UNKNOWN", "application/octet-stream", False

    # 1. PE Executable / DLL
    pe_kind = detect_pe_kind(head)
    if pe_kind is not None:
        mismatch = ext not in {".exe", ".dll"}
        if ext == ".exe" and pe_kind == "DLL":
            mismatch = True
        elif ext == ".dll" and pe_kind == "EXE":
            mismatch = True
        return pe_kind, "application/vnd.microsoft.portable-executable", mismatch

    # 2. PDF
    if head.startswith(b"%PDF-"):
        return "PDF", "application/pdf", ext != ".pdf"

    # 3. ZIP / DOCX / XLSX
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        sub, mime = detect_zip_subtype_bytes(data)
        expected = {
            "ZIP": {".zip"},
            "DOCX": {".docx", ".zip"},
            "XLSX": {".xlsx", ".zip"},
        }.get(sub, {".zip"})
        return sub, mime, ext not in expected

    # 4. Images, Videos, Audio, Other Archives / ELF
    media = detect_media_type(head, ext)
    if media is not None:
        dtype, mime, expected_exts = media
        mismatch = bool(ext) and ext not in expected_exts
        return dtype, mime, mismatch

    # 5. Text / Script formats (including SVG)
    if is_mostly_text(head):
        head_lower = head.lstrip().lower()
        if ext == ".svg" or head_lower.startswith(b"<svg") or (head_lower.startswith(b"<?xml") and b"<svg" in head_lower):
            return "SVG", "image/svg+xml", ext not in {".svg", ".xml"}
        text_map = {
            ".js": ("JS", "application/javascript"),
            ".py": ("PY", "text/x-python"),
            ".bat": ("BAT", "application/x-bat"),
            ".ps1": ("PS1", "application/x-powershell"),
            ".txt": ("TXT", "text/plain"),
        }
        if ext in text_map:
            dtype, mime = text_map[ext]
            return dtype, mime, False
        if ext in {".exe", ".dll", ".pdf", ".zip", ".docx", ".xlsx", ".png", ".jpg", ".jpeg", ".mp4", ".mkv", ".avi"}:
            # Text disguised with a binary/media extension
            return "TXT", "text/plain", True
        return (ext.lstrip(".").upper() or "TXT"), "text/plain", False

    # 6. Any other binary format
    mismatch = ext in {".txt", ".js", ".py", ".bat", ".ps1", ".svg"}
    return (ext.lstrip(".").upper() or "BINARY"), "application/octet-stream", mismatch


def save_untrusted_upload(
    content: bytes,
    original_filename: str,
    temp_dir: str,
    max_bytes: int,
) -> ValidatedFile:
    if len(content) == 0:
        raise ValueError("Uploaded file is empty (0 bytes).")
    if len(content) > max_bytes:
        raise ValueError(f"File size ({len(content)} bytes) exceeds limit of {max_bytes} bytes.")

    file_id = str(uuid.uuid4())
    sanitized = sanitize_filename(original_filename)
    ext = Path(sanitized).suffix.lower()

    base_dir = Path(temp_dir).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    # Randomized server-side filename; never trust user path
    temp_path = (base_dir / f"{file_id}.bin").resolve()
    if temp_path.parent != base_dir:
        raise ValueError("Invalid upload storage path.")

    try:
        temp_path.write_bytes(content)
    except OSError:
        # Host AV may intercept test signatures (e.g., EICAR); continue safely from in-memory bytes
        pass
    dtype, mime, mismatch = detect_file_type_bytes(content, ext)

    return ValidatedFile(
        file_id=file_id,
        original_filename=original_filename or "unnamed.bin",
        sanitized_filename=sanitized,
        extension=ext,
        detected_type=dtype,
        mime_type=mime,
        file_size=len(content),
        extension_mismatch=mismatch,
        temp_path=temp_path,
        raw_bytes=content,
    )
