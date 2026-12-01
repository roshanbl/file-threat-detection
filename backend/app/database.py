import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .config import settings

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS ScannedFiles (
    id TEXT PRIMARY KEY,
    original_filename TEXT NOT NULL,
    sanitized_filename TEXT NOT NULL,
    file_extension TEXT NOT NULL,
    detected_type TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    md5 TEXT NOT NULL,
    extension_mismatch INTEGER NOT NULL DEFAULT 0,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ScanResults (
    scan_id TEXT PRIMARY KEY,
    file_id TEXT NOT NULL REFERENCES ScannedFiles(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    classification TEXT NOT NULL,
    threat_score INTEGER NOT NULL DEFAULT 0,
    explanation TEXT NOT NULL,
    scan_duration_ms INTEGER NOT NULL DEFAULT 0,
    vt_status TEXT NOT NULL DEFAULT 'NOT_REQUESTED',
    vt_result_json TEXT NOT NULL DEFAULT '{}',
    analyzed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ThreatDetections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES ScanResults(scan_id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    indicator TEXT NOT NULL,
    description TEXT NOT NULL,
    score_impact INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS YaraMatches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES ScanResults(scan_id) ON DELETE CASCADE,
    rule_name TEXT NOT NULL,
    rule_namespace TEXT NOT NULL DEFAULT 'default',
    severity TEXT NOT NULL DEFAULT 'MEDIUM',
    description TEXT NOT NULL DEFAULT '',
    matched_strings_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS ScanHistory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES ScanResults(scan_id) ON DELETE CASCADE,
    file_id TEXT NOT NULL REFERENCES ScannedFiles(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    stage TEXT NOT NULL,
    message TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ApplicationSettings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scanned_files_sha256 ON ScannedFiles(sha256);
CREATE INDEX IF NOT EXISTS idx_scan_results_class ON ScanResults(classification);
CREATE INDEX IF NOT EXISTS idx_scan_results_analyzed ON ScanResults(analyzed_at DESC);
CREATE INDEX IF NOT EXISTS idx_threat_detections_scan ON ThreatDetections(scan_id);
CREATE INDEX IF NOT EXISTS idx_yara_matches_scan ON YaraMatches(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_history_scan ON ScanHistory(scan_id);
"""

DEFAULT_SETTINGS = {
    "max_file_size_mb": str(settings.max_file_size_mb),
    "enable_yara": "true",
    "enable_static_analysis": "true",
    "enable_heuristics": "true",
    "enable_vt_lookup": "false",
    "auto_cleanup_temp": "true",
}


def init_db(db_path: str | None = None) -> None:
    target = db_path or settings.database_path
    Path(target).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as conn:
        conn.executescript(SCHEMA_SQL)
        for k, v in DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO ApplicationSettings (key, value, updated_at) VALUES (?, ?, datetime('now'))",
                (k, v),
            )
        conn.commit()


@contextmanager
def get_conn(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    target = db_path or settings.database_path
    conn = sqlite3.connect(target, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
    finally:
        conn.close()
