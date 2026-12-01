import json
from typing import Any

from .database import get_conn


def get_scan_detail(scan_id: str) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT sr.*, sf.sanitized_filename, sf.file_extension, sf.detected_type,
                   sf.mime_type, sf.file_size, sf.sha256, sf.md5, sf.extension_mismatch, sf.metadata_json
            FROM ScanResults sr
            JOIN ScannedFiles sf ON sf.id = sr.file_id
            WHERE sr.scan_id = ?
            """,
            (scan_id,),
        ).fetchone()
        if not row:
            return None

        inds = conn.execute(
            "SELECT category, severity, indicator, description, score_impact FROM ThreatDetections WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()
        yaras = conn.execute(
            "SELECT rule_name, rule_namespace, severity, description, matched_strings_json FROM YaraMatches WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()

        return {
            "scan_id": row["scan_id"],
            "file_id": row["file_id"],
            "filename": row["sanitized_filename"],
            "file_extension": row["file_extension"],
            "detected_type": row["detected_type"],
            "mime_type": row["mime_type"],
            "file_size": row["file_size"],
            "sha256": row["sha256"],
            "md5": row["md5"],
            "extension_mismatch": bool(row["extension_mismatch"]),
            "status": row["status"],
            "classification": row["classification"],
            "threat_score": row["threat_score"],
            "explanation": row["explanation"],
            "scan_duration_ms": row["scan_duration_ms"],
            "analyzed_at": row["analyzed_at"],
            "vt_status": row["vt_status"],
            "vt_result": json.loads(row["vt_result_json"] or "{}"),
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "indicators": [dict(i) for i in inds],
            "yara_matches": [
                {
                    "rule_name": y["rule_name"],
                    "rule_namespace": y["rule_namespace"],
                    "severity": y["severity"],
                    "description": y["description"],
                    "matched_strings": json.loads(y["matched_strings_json"] or "[]"),
                }
                for y in yaras
            ],
        }


def list_scans(
    search: str = "",
    classification: str = "",
    sort_by: str = "date",
    sort_dir: str = "desc",
    limit: int = 100,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if search.strip():
        like = f"%{search.strip().lower()}%"
        clauses.append("(LOWER(sf.sanitized_filename) LIKE ? OR LOWER(sf.sha256) LIKE ? OR LOWER(sf.md5) LIKE ?)")
        params.extend([like, like, like])
    if classification.strip() and classification.upper() != "ALL":
        clauses.append("sr.classification = ?")
        params.append(classification.upper())

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    if sort_by == "filename":
        order_sql = "LOWER(sf.sanitized_filename) ASC, sr.analyzed_at DESC"
    elif sort_by == "severity":
        order_sql = "sr.threat_score DESC, sr.analyzed_at DESC"
    else:
        order_sql = "sr.analyzed_at DESC"

    with get_conn() as conn:
        rows = conn.execute(
            f"""
            SELECT sr.scan_id, sr.file_id, sf.sanitized_filename AS filename, sf.file_extension,
                   sf.detected_type, sf.file_size, sf.sha256, sf.md5,
                   sr.status, sr.classification, sr.threat_score, sr.scan_duration_ms, sr.analyzed_at
            FROM ScanResults sr
            JOIN ScannedFiles sf ON sf.id = sr.file_id
            {where_sql}
            ORDER BY {order_sql}
            LIMIT ?
            """,
            (*params, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def get_dashboard_stats() -> dict[str, Any]:
    with get_conn() as conn:
        counts = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN classification = 'CLEAN' THEN 1 ELSE 0 END) AS clean_count,
                SUM(CASE WHEN classification = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_count,
                SUM(CASE WHEN classification = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious_count,
                SUM(CASE WHEN classification = 'UNKNOWN' THEN 1 ELSE 0 END) AS unknown_count
            FROM ScanResults
            """
        ).fetchone()

        total = counts["total"] or 0
        clean = counts["clean_count"] or 0
        suspicious = counts["suspicious_count"] or 0
        malicious = counts["malicious_count"] or 0
        unknown = counts["unknown_count"] or 0

        recent_scans = [
            dict(r)
            for r in conn.execute(
                """
                SELECT sr.scan_id, sf.sanitized_filename AS filename, sf.detected_type,
                       sf.file_size, sr.classification, sr.threat_score, sr.analyzed_at
                FROM ScanResults sr
                JOIN ScannedFiles sf ON sf.id = sr.file_id
                ORDER BY sr.analyzed_at DESC
                LIMIT 8
                """
            ).fetchall()
        ]

        recent_events = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, scan_id, event_type, stage, message, recorded_at
                FROM ScanHistory
                ORDER BY id DESC
                LIMIT 12
                """
            ).fetchall()
        ]

        # Real time-window metrics for MetricsBoard (7D, 30D, 90D)
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        timestamps: list[datetime] = []
        for r in conn.execute("SELECT analyzed_at FROM ScanResults").fetchall():
            try:
                timestamps.append(datetime.fromisoformat(r["analyzed_at"].replace("Z", "+00:00")))
            except Exception:
                pass

        metrics_board: dict[str, dict[str, Any]] = {}
        for key, days in (("7D", 7), ("30D", 30), ("90D", 90)):
            win_start = now - timedelta(days=days)
            prev_start = now - timedelta(days=days * 2)
            curr_ts = [t for t in timestamps if t >= win_start]
            prev_count = sum(1 for t in timestamps if prev_start <= t < win_start)
            curr_count = len(curr_ts)
            if prev_count > 0:
                delta = round(((curr_count - prev_count) / prev_count) * 100)
            else:
                delta = 100 if curr_count > 0 else 0

            # Bucket curr_ts into 7 equal slices, scaled 0..8 layers
            raw_buckets = [0] * 7
            span_sec = days * 86400
            for t in curr_ts:
                idx = min(6, max(0, int(((t - win_start).total_seconds() / span_sec) * 7)))
                raw_buckets[idx] += 1
            peak = max(raw_buckets) if any(raw_buckets) else 1
            bars = [0 if b == 0 else max(1, round((b / peak) * 8)) for b in raw_buckets]
            metrics_board[key] = {"total": curr_count, "delta": delta, "bars": bars}

        return {
            "total_scans": total,
            "clean_count": clean,
            "suspicious_count": suspicious,
            "malicious_count": malicious,
            "unknown_count": unknown,
            "threats_detected": suspicious + malicious,
            "recent_scans": recent_scans,
            "distribution": [
                {"name": "CLEAN", "count": clean},
                {"name": "SUSPICIOUS", "count": suspicious},
                {"name": "MALICIOUS", "count": malicious},
                {"name": "UNKNOWN", "count": unknown},
            ],
            "recent_events": recent_events,
            "metrics_board": metrics_board,
        }
