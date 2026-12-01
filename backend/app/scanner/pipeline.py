import asyncio
import json
import time
from datetime import datetime, timezone
from typing import Any

from ..config import settings
from ..database import get_conn
from .file_validator import ValidatedFile
from .hash_engine import compute_hashes
from .heuristic_engine import evaluate_threat
from .static_analyzer import Indicator, run_static_analysis
from .vt_client import lookup_hash_vt
from .yara_engine import YaraEngine, YaraHit


class ScanCancelledError(Exception):
    pass


class ConnectionManager:
    def __init__(self) -> None:
        self.scan_listeners: dict[str, set[Any]] = {}
        self.monitor_listeners: set[Any] = set()

    async def connect_scan(self, scan_id: str, ws: Any) -> None:
        await ws.accept()
        self.scan_listeners.setdefault(scan_id, set()).add(ws)

    def disconnect_scan(self, scan_id: str, ws: Any) -> None:
        if scan_id in self.scan_listeners:
            self.scan_listeners[scan_id].discard(ws)
            if not self.scan_listeners[scan_id]:
                del self.scan_listeners[scan_id]

    async def connect_monitor(self, ws: Any) -> None:
        await ws.accept()
        self.monitor_listeners.add(ws)

    def disconnect_monitor(self, ws: Any) -> None:
        self.monitor_listeners.discard(ws)

    async def emit(self, scan_id: str, payload: dict[str, Any]) -> None:
        msg = json.dumps(payload)
        for ws in list(self.scan_listeners.get(scan_id, ())):
            try:
                await ws.send_text(msg)
            except Exception:
                self.disconnect_scan(scan_id, ws)
        for ws in list(self.monitor_listeners):
            try:
                await ws.send_text(msg)
            except Exception:
                self.disconnect_monitor(ws)


ws_manager = ConnectionManager()
yara_engine = YaraEngine(settings.yara_rules_dir)
active_scans: dict[str, dict[str, Any]] = {}
cancelled_scans: set[str] = set()


def request_cancel(scan_id: str) -> bool:
    if scan_id in active_scans:
        cancelled_scans.add(scan_id)
        return True
    return False


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _get_app_settings() -> dict[str, str]:
    with get_conn() as conn:
        rows = conn.execute("SELECT key, value FROM ApplicationSettings").fetchall()
        return {r["key"]: r["value"] for r in rows}


def _record_history(scan_id: str, file_id: str, event_type: str, stage: str, message: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO ScanHistory (scan_id, file_id, event_type, stage, message, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
            (scan_id, file_id, event_type, stage, message, _now_iso()),
        )
        conn.commit()


async def _emit_stage(
    scan_id: str,
    file_id: str,
    filename: str,
    stage: str,
    message: str,
    extra: dict[str, Any] | None = None,
) -> None:
    if scan_id in cancelled_scans:
        raise ScanCancelledError("Scan cancelled by user.")
    if scan_id in active_scans:
        active_scans[scan_id]["stage"] = stage
        active_scans[scan_id]["message"] = message
    event = {
        "type": "scan_progress",
        "scan_id": scan_id,
        "file_id": file_id,
        "filename": filename,
        "stage": stage,
        "message": message,
        "timestamp": _now_iso(),
    }
    if extra:
        event.update(extra)
    await ws_manager.emit(scan_id, event)


async def execute_scan_pipeline(
    scan_id: str,
    vfile: ValidatedFile,
    vt_consent: bool = False,
) -> dict[str, Any]:
    start_ns = time.perf_counter_ns()
    app_cfg = _get_app_settings()
    active_scans[scan_id] = {
        "scan_id": scan_id,
        "file_id": vfile.file_id,
        "filename": vfile.sanitized_filename,
        "stage": "QUEUED",
        "started_at": _now_iso(),
    }

    try:
        await _emit_stage(scan_id, vfile.file_id, vfile.sanitized_filename, "VALIDATING", "Validating upload boundaries and magic bytes.")
        await asyncio.sleep(0)

        # Stage: Hashing
        await _emit_stage(scan_id, vfile.file_id, vfile.sanitized_filename, "HASHING", "Computing SHA-256 and MD5 digests.")
        hash_res = await asyncio.to_thread(compute_hashes, vfile.temp_path, vfile.raw_bytes)
        await asyncio.sleep(0)

        # Stage: YARA
        yara_hits: list[YaraHit] = []
        if app_cfg.get("enable_yara", "true") == "true":
            await _emit_stage(scan_id, vfile.file_id, vfile.sanitized_filename, "YARA_SCAN", "Running YARA signature rules.")
            yara_hits = await asyncio.to_thread(yara_engine.scan, vfile.temp_path, vfile.raw_bytes)
            await asyncio.sleep(0)

        # Stage: Static & Heuristic analysis
        static_res_meta: dict[str, Any] = {}
        indicators: list[Indicator] = []
        if app_cfg.get("enable_static_analysis", "true") == "true":
            await _emit_stage(scan_id, vfile.file_id, vfile.sanitized_filename, "STATIC_ANALYSIS", "Inspecting headers, structures, and heuristic indicators.")
            sres = await asyncio.to_thread(run_static_analysis, vfile.temp_path, vfile.detected_type, vfile.extension_mismatch, vfile.raw_bytes)
            static_res_meta = sres.metadata
            indicators = sres.indicators
            await asyncio.sleep(0)

        if hash_res.matched:
            indicators.insert(
                0,
                Indicator(
                    category="HASH",
                    severity=hash_res.match_severity or "CRITICAL",
                    indicator="known_malicious_hash",
                    description=hash_res.match_description or "Matched local malicious hash database.",
                    score_impact=90,
                ),
            )

        # Stage: Scoring
        await _emit_stage(scan_id, vfile.file_id, vfile.sanitized_filename, "HEURISTIC_SCORING", "Calculating threat score and classification.")
        verdict = evaluate_threat(vfile.detected_type, hash_res, yara_hits, indicators)

        # Stage: Optional VirusTotal hash lookup
        vt_status, vt_result = "NOT_REQUESTED", {}
        if vt_consent or app_cfg.get("enable_vt_lookup", "false") == "true":
            if vt_consent:
                await _emit_stage(scan_id, vfile.file_id, vfile.sanitized_filename, "VT_LOOKUP", "Querying VirusTotal hash reputation.")
                vt_status, vt_result = await lookup_hash_vt(hash_res.sha256, user_consent=True)

        duration_ms = max(1, int((time.perf_counter_ns() - start_ns) / 1_000_000))
        analyzed_at = _now_iso()

        # Persist to SQLite
        await _emit_stage(scan_id, vfile.file_id, vfile.sanitized_filename, "SAVING", "Persisting scan telemetry to SQLite.")
        with get_conn() as conn:
            conn.execute(
                """
                INSERT INTO ScannedFiles (
                    id, original_filename, sanitized_filename, file_extension,
                    detected_type, mime_type, file_size, sha256, md5,
                    extension_mismatch, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vfile.file_id,
                    vfile.original_filename,
                    vfile.sanitized_filename,
                    vfile.extension,
                    vfile.detected_type,
                    vfile.mime_type,
                    vfile.file_size,
                    hash_res.sha256,
                    hash_res.md5,
                    1 if vfile.extension_mismatch else 0,
                    json.dumps(static_res_meta),
                    analyzed_at,
                ),
            )
            conn.execute(
                """
                INSERT INTO ScanResults (
                    scan_id, file_id, status, classification, threat_score,
                    explanation, scan_duration_ms, vt_status, vt_result_json, analyzed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    vfile.file_id,
                    "COMPLETED",
                    verdict.classification,
                    verdict.threat_score,
                    verdict.explanation,
                    duration_ms,
                    vt_status,
                    json.dumps(vt_result),
                    analyzed_at,
                ),
            )
            for ind in indicators:
                conn.execute(
                    """
                    INSERT INTO ThreatDetections (scan_id, category, severity, indicator, description, score_impact)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (scan_id, ind.category, ind.severity, ind.indicator, ind.description, ind.score_impact),
                )
            for ym in yara_hits:
                conn.execute(
                    """
                    INSERT INTO YaraMatches (scan_id, rule_name, rule_namespace, severity, description, matched_strings_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (scan_id, ym.rule_name, ym.rule_namespace, ym.severity, ym.description, json.dumps(ym.matched_strings)),
                )
            conn.commit()

        _record_history(scan_id, vfile.file_id, "SCAN_COMPLETED", verdict.classification, f"{vfile.sanitized_filename} -> {verdict.classification} ({verdict.threat_score}/100)")

        result_payload = {
            "scan_id": scan_id,
            "file_id": vfile.file_id,
            "filename": vfile.sanitized_filename,
            "file_extension": vfile.extension,
            "detected_type": vfile.detected_type,
            "mime_type": vfile.mime_type,
            "file_size": vfile.file_size,
            "sha256": hash_res.sha256,
            "md5": hash_res.md5,
            "extension_mismatch": vfile.extension_mismatch,
            "status": "COMPLETED",
            "classification": verdict.classification,
            "threat_score": verdict.threat_score,
            "explanation": verdict.explanation,
            "scan_duration_ms": duration_ms,
            "analyzed_at": analyzed_at,
            "vt_status": vt_status,
            "vt_result": vt_result,
            "metadata": static_res_meta,
            "indicators": [ind.__dict__ for ind in indicators],
            "yara_matches": [ym.__dict__ for ym in yara_hits],
        }

        await ws_manager.emit(
            scan_id,
            {
                "type": "scan_completed",
                "scan_id": scan_id,
                "filename": vfile.sanitized_filename,
                "classification": verdict.classification,
                "threat_score": verdict.threat_score,
                "stage": "COMPLETED",
                "timestamp": analyzed_at,
                "result": result_payload,
            },
        )
        return result_payload

    except ScanCancelledError:
        await ws_manager.emit(
            scan_id,
            {
                "type": "scan_cancelled",
                "scan_id": scan_id,
                "filename": vfile.sanitized_filename,
                "stage": "CANCELLED",
                "timestamp": _now_iso(),
            },
        )
        raise
    finally:
        active_scans.pop(scan_id, None)
        cancelled_scans.discard(scan_id)
        if app_cfg.get("auto_cleanup_temp", "true") == "true":
            try:
                vfile.temp_path.unlink(missing_ok=True)
            except Exception:
                pass
