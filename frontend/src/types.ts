export type Classification = "CLEAN" | "SUSPICIOUS" | "MALICIOUS" | "UNKNOWN";

export interface ThreatIndicator {
  category: string;
  severity: string;
  indicator: string;
  description: string;
  score_impact: number;
}

export interface YaraMatch {
  rule_name: string;
  rule_namespace: string;
  severity: string;
  description: string;
  matched_strings: string[];
}

export interface ScanResult {
  scan_id: string;
  file_id: string;
  filename: string;
  file_extension: string;
  detected_type: string;
  mime_type: string;
  file_size: number;
  sha256: string;
  md5: string;
  extension_mismatch: boolean;
  status: string;
  classification: Classification;
  threat_score: number;
  explanation: string;
  scan_duration_ms: number;
  analyzed_at: string;
  vt_status: string;
  vt_result: Record<string, unknown>;
  metadata: Record<string, unknown>;
  indicators: ThreatIndicator[];
  yara_matches: YaraMatch[];
}

export interface ScanSummary {
  scan_id: string;
  file_id?: string;
  filename: string;
  file_extension?: string;
  detected_type: string;
  file_size: number;
  sha256?: string;
  md5?: string;
  status?: string;
  classification: Classification;
  threat_score: number;
  scan_duration_ms?: number;
  analyzed_at: string;
}

export interface DashboardData {
  total_scans: number;
  clean_count: number;
  suspicious_count: number;
  malicious_count: number;
  unknown_count: number;
  threats_detected: number;
  recent_scans: ScanSummary[];
  distribution: { name: string; count: number }[];
  recent_events: {
    id: number;
    scan_id: string;
    event_type: string;
    stage: string;
    message: string;
    recorded_at: string;
  }[];
  metrics_board?: Record<"7D" | "30D" | "90D", { total: number; delta: number; bars: number[] }>;
}

export interface ScanProgressEvent {
  type: "scan_progress" | "scan_completed" | "scan_cancelled";
  scan_id: string;
  file_id?: string;
  filename?: string;
  stage: string;
  message?: string;
  classification?: Classification;
  threat_score?: number;
  timestamp: string;
  result?: ScanResult;
}
