from typing import Any
from pydantic import BaseModel, Field


class ThreatIndicator(BaseModel):
    category: str
    severity: str
    indicator: str
    description: str
    score_impact: int = 0


class YaraMatchItem(BaseModel):
    rule_name: str
    rule_namespace: str = "default"
    severity: str = "MEDIUM"
    description: str = ""
    matched_strings: list[str] = Field(default_factory=list)


class ScanResultOut(BaseModel):
    scan_id: str
    file_id: str
    filename: str
    file_extension: str
    detected_type: str
    mime_type: str
    file_size: int
    sha256: str
    md5: str
    extension_mismatch: bool
    status: str
    classification: str
    threat_score: int
    explanation: str
    scan_duration_ms: int
    analyzed_at: str
    vt_status: str = "NOT_REQUESTED"
    vt_result: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    indicators: list[ThreatIndicator] = Field(default_factory=list)
    yara_matches: list[YaraMatchItem] = Field(default_factory=list)


class DashboardStats(BaseModel):
    total_scans: int
    clean_count: int
    suspicious_count: int
    malicious_count: int
    unknown_count: int
    threats_detected: int
    recent_scans: list[dict[str, Any]]
    distribution: list[dict[str, Any]]
    recent_events: list[dict[str, Any]]
    metrics_board: dict[str, Any] = Field(default_factory=dict)


class SettingsUpdate(BaseModel):
    max_file_size_mb: int | None = Field(default=None, ge=1, le=100)
    enable_yara: bool | None = None
    enable_static_analysis: bool | None = None
    enable_heuristics: bool | None = None
    enable_vt_lookup: bool | None = None
    auto_cleanup_temp: bool | None = None


class YaraRuleCreate(BaseModel):
    filename: str
    content: str
