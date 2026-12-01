# PIXELGUARD — Real-Time File Threat Detection System

PIXELGUARD is an academic Project-Based Learning (PBL) cybersecurity platform combining a **black-and-white interactive retro-pixel OS interface** with a **real-time multi-layer file analysis engine** built on FastAPI, YARA, SQLite, and WebSockets.

## Features
- **Real-Time Analysis Pipeline:** Streaming WebSocket stage updates (`VALIDATING` -> `HASHING` -> `YARA_SCAN` -> `STATIC_ANALYSIS` -> `HEURISTIC_SCORING` -> `SAVING` -> `COMPLETED`).
- **Multi-Method Threat Detection:**
  - **Signature-Based:** Live `yara-python` rule compilation and matching (`backend/yara_rules/*.yar`).
  - **Hash-Based:** SHA-256 & MD5 digest calculation compared against a local signature DB (including official EICAR test hashes).
  - **Static Analysis:** Magic-byte type identification, extension-mismatch detection, PE header/section entropy & Win32 API inspection, PDF active tag inspection (`/JavaScript`, `/OpenAction`, `/Launch`), ZIP/DOCX/XLSX inspection with **ZIP bomb protection** and Office VBA macro (`vbaProject.bin`) detection, and script pattern analysis.
  - **Heuristic Scoring:** Explainable `0–100` threat score and `CLEAN` / `SUSPICIOUS` / `MALICIOUS` / `UNKNOWN` classification.
  - **Optional VirusTotal Reputation:** Server-side SHA-256 lookup (`VT_API_KEY`) only when the user explicitly opts in.
- **Reports & Persistence:** SQLite database (`ScannedFiles`, `ScanResults`, `ThreatDetections`, `YaraMatches`, `ScanHistory`, `ApplicationSettings`) + downloadable JSON and PDF reports.

---

## Local Setup

### 1. Environment Variables
Copy `.env.example` to `.env` and adjust as needed (leave `VT_API_KEY` blank if not using VirusTotal):
```bash
cp .env.example .env
```

### 2. Backend (Python 3.12+)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000

 .\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

### 3. Main Frontend (Node 20+)
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

### 4. Standalone Settings Console (Node 20+)
```powershell
cd settings-frontend
npm install
npm run dev
```
Open `http://localhost:5174`.

### 5. Docker Setup
```bash
docker compose up --build
```
- Main Frontend: `http://localhost:5173`
- Settings Console: `http://localhost:5174`
- Backend API: `http://localhost:8000/docs`

---

## Running Tests
### Backend (`pytest`)
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

### Frontend (`vitest` + TypeScript)
```powershell
cd frontend
npm test
npm run build
```

---

## Known Limitations
- PE import inspection scans for known API symbol strings rather than resolving full IAT ordinal-only imports.
- ZIP bomb protection inspects central directory headers without extracting archive entries to disk.
- Uploaded files are never executed; dynamic sandboxing is intentionally out of scope for host safety.
