import io
import struct
import zipfile
from pathlib import Path

from app.scanner.file_validator import sanitize_filename, save_untrusted_upload
from app.scanner.hash_engine import compute_hashes
from app.scanner.heuristic_engine import evaluate_threat
from app.scanner.static_analyzer import run_static_analysis
from app.scanner.yara_engine import YaraEngine

EICAR_STR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _make_minimal_pe(is_dll: bool = False, extra: bytes = b"") -> bytes:
    buf = bytearray(256 + len(extra))
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    chars = 0x2102 if is_dll else 0x0102
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 0, 0, 0, 0, 0, chars)
    if extra:
        buf[256:] = extra
    return bytes(buf)


def test_path_traversal_sanitization():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\evil?.exe") == "evil_.exe"
    assert sanitize_filename("...") == "unnamed.bin"


def test_eicar_hash_and_yara(tmp_path: Path):
    vfile = save_untrusted_upload(EICAR_STR, "eicar.txt", str(tmp_path), 1024 * 1024)
    hres = compute_hashes(data=vfile.raw_bytes)
    assert hres.matched is True
    assert hres.sha256 == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    assert hres.md5 == "44d88612fea8a8f36de82e1278abb02f"

    engine = YaraEngine(str(Path(__file__).resolve().parent.parent / "yara_rules"))
    hits = engine.scan(data=vfile.raw_bytes)
    assert any(h.rule_name == "EICAR_Test_File" for h in hits)

    verdict = evaluate_threat(vfile.detected_type, hres, hits, [])
    assert verdict.classification == "MALICIOUS"
    assert verdict.threat_score >= 90


def test_pe_type_and_extension_mismatch(tmp_path: Path):
    pe_bytes = _make_minimal_pe(is_dll=False, extra=b"VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread\x00")
    vfile = save_untrusted_upload(pe_bytes, "invoice.pdf", str(tmp_path), 1024 * 1024)
    assert vfile.detected_type == "EXE"
    assert vfile.extension_mismatch is True

    sres = run_static_analysis(vfile.temp_path, vfile.detected_type, vfile.extension_mismatch)
    ind_names = {i.indicator for i in sres.indicators}
    assert "extension_mismatch" in ind_names
    assert "pe_suspicious_api_cluster" in ind_names


def test_malformed_zip_handling(tmp_path: Path):
    bad_zip = b"PK\x03\x04corrupted_central_directory_bytes"
    vfile = save_untrusted_upload(bad_zip, "broken.zip", str(tmp_path), 1024 * 1024)
    assert vfile.detected_type == "ZIP"
    sres = run_static_analysis(vfile.temp_path, vfile.detected_type, vfile.extension_mismatch)
    assert any(i.indicator == "malformed_zip" for i in sres.indicators)


def test_zip_bomb_protection(tmp_path: Path):
    # Highly compressible 2MB zero payload inside a tiny ZIP -> ratio > 100x
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
    vfile = save_untrusted_upload(buf.getvalue(), "bomb.zip", str(tmp_path), 10 * 1024 * 1024)
    sres = run_static_analysis(vfile.temp_path, vfile.detected_type, vfile.extension_mismatch)
    assert any(i.indicator == "zip_bomb_detected" for i in sres.indicators)


def test_docx_and_pdf_detection(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/document.xml", "<w:document/>")
    vfile = save_untrusted_upload(buf.getvalue(), "report.docx", str(tmp_path), 1024 * 1024)
    assert vfile.detected_type == "DOCX"
    assert vfile.extension_mismatch is False

    pdf_data = b"%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n%%EOF"
    vpdf = save_untrusted_upload(pdf_data, "doc.pdf", str(tmp_path), 1024 * 1024)
    assert vpdf.detected_type == "PDF"
    sres = run_static_analysis(vpdf.temp_path, "PDF", False)
    assert any(i.indicator == "pdf_auto_javascript" for i in sres.indicators)


def test_image_video_and_svg_detection(tmp_path: Path):
    png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xdeIEND\xaeB`\x82"
    vpng = save_untrusted_upload(png, "photo.png", str(tmp_path), 1024 * 1024)
    assert vpng.detected_type == "PNG"
    assert vpng.extension_mismatch is False

    mp4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
    vmp4 = save_untrusted_upload(mp4, "clip.mp4", str(tmp_path), 1024 * 1024)
    assert vmp4.detected_type == "MP4"
    assert vmp4.extension_mismatch is False

    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    vsvg = save_untrusted_upload(svg, "icon.svg", str(tmp_path), 1024 * 1024)
    assert vsvg.detected_type == "SVG"
    sres = run_static_analysis(vsvg.temp_path, "SVG", False, data=vsvg.raw_bytes)
    assert any(i.indicator == "svg_active_script" for i in sres.indicators)
