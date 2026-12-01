import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

from .config import settings
from .database import get_conn, init_db
from .models import DashboardStats, SettingsUpdate, YaraRuleCreate
from .queries import get_dashboard_stats, get_scan_detail, list_scans
from .reports import build_pdf_report
from .scanner.file_validator import save_untrusted_upload
from .scanner.pipeline import (
    ScanCancelledError,
    active_scans,
    execute_scan_pipeline,
    request_cancel,
    ws_manager,
    yara_engine,
)

# Simple in-memory sliding-window rate limiter per client IP
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def _check_rate_limit(client_ip: str) -> None:
    now = time.monotonic()
    bucket = _rate_buckets[client_ip]
    while bucket and now - bucket[0] > 60.0:
        bucket.popleft()
    if len(bucket) >= settings.rate_limit_per_min:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again shortly.")
    bucket.append(now)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.ensure_dirs()
    init_db()
    yara_engine.reload()
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict[str, Any]:
    db_ok = Path(settings.database_path).exists()
    return {
        "status": "ONLINE",
        "app": settings.app_name,
        "version": settings.app_version,
        "database_ready": db_ok,
        "yara_rules_loaded": len(yara_engine.rule_files),
        "yara_errors": yara_engine.load_errors,
        "active_scans": len(active_scans),
        "vt_configured": bool(settings.vt_api_key.strip()),
    }


@app.get("/api/dashboard", response_model=DashboardStats)
def dashboard() -> dict[str, Any]:
    return get_dashboard_stats()


@app.post("/api/scans/upload")
async def upload_and_scan(
    request: Request,
    file: UploadFile = File(...),
    scan_id: str | None = Form(default=None),
    vt_consent: bool = Form(default=False),
) -> JSONResponse:
    _check_rate_limit(request.client.host if request.client else "unknown")

    with get_conn() as conn:
        row = conn.execute("SELECT value FROM ApplicationSettings WHERE key = 'max_file_size_mb'").fetchone()
        max_mb = int(row["value"]) if row else settings.max_file_size_mb

    content = await file.read()
    try:
        vfile = save_untrusted_upload(
            content=content,
            original_filename=file.filename or "unnamed.bin",
            temp_dir=settings.upload_temp_dir,
            max_bytes=max_mb * 1024 * 1024,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    sid = scan_id.strip() if scan_id and scan_id.strip() else str(uuid.uuid4())
    try:
        result = await execute_scan_pipeline(sid, vfile, vt_consent=vt_consent)
        return JSONResponse(status_code=200, content=result)
    except ScanCancelledError:
        return JSONResponse(status_code=499, content={"scan_id": sid, "status": "CANCELLED"})


@app.post("/api/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str) -> dict[str, Any]:
    cancelled = request_cancel(scan_id)
    return {"scan_id": scan_id, "cancel_requested": cancelled}


@app.get("/api/scans")
def history(
    search: str = "",
    classification: str = "",
    sort_by: str = "date",
    sort_dir: str = "desc",
    limit: int = 100,
) -> list[dict[str, Any]]:
    return list_scans(search=search, classification=classification, sort_by=sort_by, sort_dir=sort_dir, limit=limit)


@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id: str) -> dict[str, Any]:
    detail = get_scan_detail(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return detail


@app.get("/api/scans/{scan_id}/report.json")
def download_json_report(scan_id: str) -> Response:
    detail = get_scan_detail(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return JSONResponse(
        content=detail,
        headers={"Content-Disposition": f'attachment; filename="pixelguard-{scan_id}.json"'},
    )


@app.get("/api/scans/{scan_id}/report.pdf")
def download_pdf_report(scan_id: str) -> Response:
    detail = get_scan_detail(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    pdf_bytes = build_pdf_report(detail)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="pixelguard-{scan_id}.pdf"'},
    )


@app.get("/api/monitor/active")
def monitor_active() -> dict[str, Any]:
    return {"active_scans": list(active_scans.values())}


@app.get("/api/settings")
def get_settings() -> dict[str, Any]:
    with get_conn() as conn:
        rows = conn.execute("SELECT key, value, updated_at FROM ApplicationSettings").fetchall()
        total_rows = conn.execute("SELECT COUNT(*) AS c FROM ScanResults").fetchone()["c"]
    db_size = Path(settings.database_path).stat().st_size if Path(settings.database_path).exists() else 0
    return {
        "settings": {r["key"]: r["value"] for r in rows},
        "vt_api_configured": bool(settings.vt_api_key.strip()),
        "database": {
            "path": settings.database_path,
            "size_bytes": db_size,
            "total_records": total_rows,
        },
        "app": {
            "name": settings.app_name,
            "version": settings.app_version,
        },
    }


@app.put("/api/settings")
def update_settings(payload: SettingsUpdate) -> dict[str, Any]:
    updates: dict[str, str] = {}
    if payload.max_file_size_mb is not None:
        updates["max_file_size_mb"] = str(payload.max_file_size_mb)
    for field in ("enable_yara", "enable_static_analysis", "enable_heuristics", "enable_vt_lookup", "auto_cleanup_temp"):
        val = getattr(payload, field)
        if val is not None:
            updates[field] = "true" if val else "false"

    with get_conn() as conn:
        for k, v in updates.items():
            conn.execute(
                "INSERT INTO ApplicationSettings (key, value, updated_at) VALUES (?, ?, datetime('now')) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                (k, v),
            )
        conn.commit()
    return get_settings()


@app.get("/api/yara/rules")
def list_yara_rules() -> dict[str, Any]:
    rules_dir = Path(settings.yara_rules_dir)
    files = []
    if rules_dir.exists():
        for f in sorted(rules_dir.glob("*.yar")):
            files.append({"filename": f.name, "content": f.read_text(encoding="utf-8", errors="ignore")})
    return {"rules": files, "errors": yara_engine.load_errors}


@app.post("/api/yara/rules")
def save_yara_rule(rule: YaraRuleCreate) -> dict[str, Any]:
    name = Path(rule.filename).name
    if not name.endswith(".yar"):
        raise HTTPException(status_code=400, detail="Rule filename must end with .yar")
    target = (Path(settings.yara_rules_dir).resolve() / name).resolve()
    if target.parent != Path(settings.yara_rules_dir).resolve():
        raise HTTPException(status_code=400, detail="Invalid rule path")
    target.write_text(rule.content, encoding="utf-8")
    yara_engine.reload()
    if yara_engine.load_errors:
        raise HTTPException(status_code=400, detail=f"YARA compile error: {'; '.join(yara_engine.load_errors)}")
    return {"saved": name, "loaded_rules": len(yara_engine.rule_files)}


@app.post("/api/yara/reload")
def reload_yara_rules() -> dict[str, Any]:
    yara_engine.reload()
    return {"loaded_rules": len(yara_engine.rule_files), "errors": yara_engine.load_errors}


@app.delete("/api/scans/{scan_id}")
async def delete_scan_record(scan_id: str) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT file_id FROM ScanResults WHERE scan_id = ?", (scan_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Scan record not found.")
        file_id = row["file_id"]
        conn.execute("DELETE FROM ScanResults WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM ScannedFiles WHERE id = ?", (file_id,))
        conn.commit()
    await ws_manager.emit(scan_id, {"type": "data_changed", "action": "deleted", "scan_id": scan_id, "stage": "ADMIN"})
    return {"deleted": scan_id}


@app.delete("/api/admin/data")
async def clear_all_data() -> dict[str, Any]:
    with get_conn() as conn:
        conn.execute("DELETE FROM ThreatDetections")
        conn.execute("DELETE FROM YaraMatches")
        conn.execute("DELETE FROM ScanHistory")
        conn.execute("DELETE FROM ScanResults")
        conn.execute("DELETE FROM ScannedFiles")
        conn.commit()
    await ws_manager.emit("admin", {"type": "data_changed", "action": "cleared", "stage": "ADMIN"})
    return {"cleared": True}


@app.post("/api/admin/seed")
async def seed_demo_data() -> dict[str, Any]:
    import hashlib
    import json
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    samples = [
        ("invoice_2026.pdf", ".pdf", "PDF", "application/pdf", 184320, "CLEAN", 0, 0, "No suspicious PDF actions or YARA hits detected."),
        ("eicar_test_drop.txt", ".txt", "TXT", "text/plain", 68, "MALICIOUS", 100, 0, "Hash matched known signature (EICAR-Test-File). YARA rule 'EICAR_Test_File' matched."),
        ("build_notes.txt", ".txt", "TXT", "text/plain", 4120, "CLEAN", 0, 1, "Plain UTF-8 text; no heuristic indicators."),
        ("update_helper.ps1", ".ps1", "PS1", "application/x-powershell", 3840, "SUSPICIOUS", 45, 2, "PowerShell script contains Invoke-Expression and DownloadString indicators."),
        ("banner_preview.png", ".png", "PNG", "image/png", 94210, "CLEAN", 0, 2, "Valid PNG image with no trailing payload."),
        ("payload_injector.exe", ".exe", "EXE", "application/vnd.microsoft.portable-executable", 312800, "MALICIOUS", 85, 3, "PE references VirtualAllocEx, WriteProcessMemory, CreateRemoteThread and high-entropy sections."),
        ("promo_clip.mp4", ".mp4", "MP4", "video/mp4", 2410500, "CLEAN", 0, 5, "Valid MP4 container; no embedded script markers."),
        ("macro_draft.docx", ".docx", "DOCX", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", 78900, "SUSPICIOUS", 35, 9, "Office document contains embedded VBA macro binary (vbaProject.bin)."),
        ("q4_budget.xlsx", ".xlsx", "XLSX", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", 62400, "CLEAN", 0, 12, "Clean OpenXML workbook."),
        ("widget_bundle.js", ".js", "JS", "application/javascript", 15200, "SUSPICIOUS", 30, 18, "Script combines eval() with obfuscated string decoding."),
        ("archive_bomb.zip", ".zip", "ZIP", "application/zip", 12400, "MALICIOUS", 70, 22, "Archive triggers ZIP bomb protection (ratio > 100x)."),
        ("release_pkg.tar.gz", ".gz", "GZIP", "application/gzip", 48200, "CLEAN", 0, 27, "Standard compressed archive; no threats detected."),
        ("unknown_dump.bin", ".bin", "UNKNOWN", "application/octet-stream", 51200, "UNKNOWN", 10, 42, "Unrecognized binary format; no malicious signatures detected."),
        ("legacy_patch.bat", ".bat", "BAT", "application/x-bat", 2150, "SUSPICIOUS", 35, 61, "Batch script invokes PowerShell web download."),
        ("audit_backup.pdf", ".pdf", "PDF", "application/pdf", 192400, "CLEAN", 0, 78, "Valid PDF document with no active scripts."),
    ]

    inserted = 0
    with get_conn() as conn:
        for idx, (fname, ext, dtype, mime, size, cls, score, days_ago, expl) in enumerate(samples):
            file_id = str(uuid.uuid4())
            scan_id = str(uuid.uuid4())
            ts = (now - timedelta(days=days_ago, hours=idx)).isoformat()
            sha = hashlib.sha256(f"{fname}-{scan_id}".encode()).hexdigest()
            md5 = hashlib.md5(f"{fname}-{scan_id}".encode()).hexdigest()

            conn.execute(
                """
                INSERT INTO ScannedFiles (
                    id, original_filename, sanitized_filename, file_extension,
                    detected_type, mime_type, file_size, sha256, md5,
                    extension_mismatch, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (file_id, fname, fname, ext, dtype, mime, size, sha, md5, json.dumps({"seeded": True}), ts),
            )
            conn.execute(
                """
                INSERT INTO ScanResults (
                    scan_id, file_id, status, classification, threat_score,
                    explanation, scan_duration_ms, vt_status, vt_result_json, analyzed_at
                ) VALUES (?, ?, 'COMPLETED', ?, ?, ?, ?, 'NOT_REQUESTED', '{}', ?)
                """,
                (scan_id, file_id, cls, score, expl, 12 + idx * 3, ts),
            )
            conn.execute(
                "INSERT INTO ScanHistory (scan_id, file_id, event_type, stage, message, recorded_at) VALUES (?, ?, 'ADMIN_SEED', ?, ?, ?)",
                (scan_id, file_id, cls, f"Seeded {fname} -> {cls} ({score}/100)", ts),
            )
            inserted += 1
        conn.commit()

    await ws_manager.emit("admin", {"type": "data_changed", "action": "seeded", "count": inserted, "stage": "ADMIN"})
    return {"seeded": inserted}


@app.websocket("/ws/scans/{scan_id}")
async def ws_scan(websocket: WebSocket, scan_id: str) -> None:
    await ws_manager.connect_scan(scan_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect_scan(scan_id, websocket)


@app.websocket("/ws/monitor")
async def ws_monitor(websocket: WebSocket) -> None:
    await ws_manager.connect_monitor(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect_monitor(websocket)
