# PIXELGUARD Architecture & API Reference

## Architecture Overview
```text
[React + Vite + Tailwind + Framer Motion]
       |  REST (/api/*) & WebSockets (/ws/scans/{id}, /ws/monitor)
       v
[FastAPI Backend]
  |-- File Validator (UUID temp name, size cap, magic-byte & extension mismatch check)
  |-- Hash Engine (SHA-256, MD5, local EICAR/signature DB)
  |-- YARA Engine (yara-python compiled *.yar rules)
  |-- Static & Heuristic Engine (PE, PDF, ZIP/DOCX/XLSX + ZIP bomb guard, scripts)
  |-- Optional VirusTotal Client (SHA-256 hash lookup with user consent)
  |-- Report Generator (JSON & ReportLab PDF)
  v
[SQLite Database]
  ScannedFiles | ScanResults | ThreatDetections | YaraMatches | ScanHistory | ApplicationSettings
```

## REST API Endpoints
- `GET /api/health` — Backend scanner health, loaded YARA rules, active scan count.
- `GET /api/dashboard` — Aggregated counts, classification distribution, recent scans & events.
- `POST /api/scans/upload` — Multipart file upload (`file`, optional `scan_id`, `vt_consent`).
- `POST /api/scans/{scan_id}/cancel` — Request safe cancellation of an active scan.
- `GET /api/scans` — Search (`search`), filter (`classification`), sort (`sort_by`, `sort_dir`).
- `GET /api/scans/{scan_id}` — Full scan detail, indicators, YARA matches, metadata.
- `GET /api/scans/{scan_id}/report.json` — Download JSON report.
- `GET /api/scans/{scan_id}/report.pdf` — Download PDF report.
- `GET /api/monitor/active` — Currently executing scan jobs.
- `GET /api/settings` / `PUT /api/settings` — Scanner configuration & DB stats.
- `GET /api/yara/rules` / `POST /api/yara/rules` / `POST /api/yara/reload` — YARA rule management.

## WebSocket Endpoints
- `WS /ws/scans/{scan_id}` — Stage-by-stage progress for a specific scan.
- `WS /ws/monitor` — Global live stream of all scan stages and threat alerts.
