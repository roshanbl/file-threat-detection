import { motion } from "framer-motion";
import { FolderOpen, Upload, XCircle } from "lucide-react";
import { useRef, useState } from "react";
import { api, getWsBase } from "../api";
import { PixelScannerWindow } from "../components/PixelScannerWindow";
import { ScanDetailView } from "../components/ScanDetailView";
import type { ScanProgressEvent, ScanResult } from "../types";

const STAGE_PROGRESS: Record<string, number> = {
  IDLE: 0,
  QUEUED: 10,
  VALIDATING: 20,
  HASHING: 35,
  YARA_SCAN: 55,
  STATIC_ANALYSIS: 72,
  HEURISTIC_SCORING: 85,
  VT_LOOKUP: 92,
  SAVING: 96,
  COMPLETED: 100,
  CANCELLED: 0,
};

async function collectEntries(entry: FileSystemEntry): Promise<File[]> {
  if (entry.isFile) {
    return new Promise((resolve) => {
      (entry as FileSystemFileEntry).file(
        (file) => resolve([file]),
        () => resolve([])
      );
    });
  }
  if (entry.isDirectory) {
    const reader = (entry as FileSystemDirectoryEntry).createReader();
    const allFiles: File[] = [];
    const readBatch = (): Promise<FileSystemEntry[]> =>
      new Promise((resolve) => reader.readEntries(resolve, () => resolve([])));
    let batch = await readBatch();
    while (batch.length > 0) {
      for (const child of batch) {
        const nested = await collectEntries(child);
        allFiles.push(...nested);
      }
      batch = await readBatch();
    }
    return allFiles;
  }
  return [];
}

async function extractDroppedFiles(dt: DataTransfer): Promise<File[]> {
  const items = dt.items;
  if (items && items.length > 0) {
    const entries: FileSystemEntry[] = [];
    for (let i = 0; i < items.length; i++) {
      const entry = items[i].webkitGetAsEntry?.();
      if (entry) entries.push(entry);
    }
    if (entries.length > 0) {
      const nested = await Promise.all(entries.map(collectEntries));
      const flat = nested.flat();
      if (flat.length > 0) return flat;
    }
  }
  return Array.from(dt.files);
}

export function ScannerPage() {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const folderRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [queueInfo, setQueueInfo] = useState<string | null>(null);
  const [stage, setStage] = useState("IDLE");
  const [progress, setProgress] = useState(0);
  const [vtConsent, setVtConsent] = useState(false);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [showParticles, setShowParticles] = useState(false);

  const scanFiles = async (files: FileList | File[]) => {
    const list = Array.from(files).filter((f) => f.size > 0);
    if (list.length === 0) {
      setError("No non-empty files found to scan.");
      return;
    }

    setError(null);
    setScanning(true);
    setShowParticles(false);
    const completed: ScanResult[] = [];

    for (let idx = 0; idx < list.length; idx++) {
      const file = list[idx];
      const scanId = crypto.randomUUID();
      setActiveScanId(scanId);
      setQueueInfo(`FILE ${idx + 1} / ${list.length}: ${file.name}`);
      setStage("QUEUED");
      setProgress(10);

      const ws = new WebSocket(`${getWsBase()}/ws/scans/${scanId}`);
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data) as ScanProgressEvent;
          setStage(msg.stage);
          setProgress(STAGE_PROGRESS[msg.stage] ?? 50);
        } catch {
          // ignore
        }
      };

      try {
        const res = await api.uploadScan(file, scanId, vtConsent);
        setStage("COMPLETED");
        setProgress(100);
        completed.push(res);
        setResults((prev) => [res, ...prev]);
        setSelectedIdx(0);
        if (res.classification === "CLEAN") {
          setShowParticles(true);
        }
      } catch (e) {
        setError(`${file.name}: ${e instanceof Error ? e.message : "Scan failed"}`);
      } finally {
        ws.close();
      }
    }

    setActiveScanId(null);
    setQueueInfo(null);
    setScanning(false);
  };

  const handleCancel = async () => {
    if (!activeScanId) return;
    try {
      await api.cancelScan(activeScanId);
      setStage("CANCELLED");
    } catch {
      // ignore
    }
  };

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-pixel text-base text-white">FILE SCANNER</h1>
          <p className="mt-1 text-xs text-neutral-400">
            Supports all file formats (videos, images, executables, documents, archives, scripts, and folders). Files are never executed.
          </p>
        </div>
        {scanning && activeScanId && (
          <button
            type="button"
            onClick={() => void handleCancel()}
            className="pixel-btn inline-flex items-center gap-2 px-3 py-2 text-xs"
          >
            <XCircle size={14} /> CANCEL SCAN
          </button>
        )}
      </div>

      {/* Retro OS Pixel Transfer Window */}
      <PixelScannerWindow
        title={queueInfo ? `PIXELGUARD // ${queueInfo}` : "PIXELGUARD.EXE // ENGINE"}
        stage={stage}
        progress={progress}
        isScanning={scanning}
        showParticles={showParticles}
      />

      {/* Drag & Drop Zone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={async (e) => {
          e.preventDefault();
          setDragging(false);
          const dropped = await extractDroppedFiles(e.dataTransfer);
          if (dropped.length > 0) {
            void scanFiles(dropped);
          }
        }}
        className={`pixel-box flex flex-col items-center justify-center gap-3 p-8 text-center transition-colors ${
          dragging ? "border-2 border-white bg-neutral-950" : ""
        }`}
      >
        <Upload size={28} className="text-white" />
        <p className="font-pixel text-[10px] text-white">
          DRAG &amp; DROP FILES, VIDEOS, IMAGES, OR FOLDERS
        </p>
        <p className="text-xs text-neutral-500">
          Real-time hashing, YARA signature matching, magic-byte &amp; polyglot inspection, and heuristic scoring.
        </p>

        <input
          ref={inputRef}
          type="file"
          multiple
          accept="*/*"
          className="hidden"
          onChange={(e) => {
            if (e.target.files) void scanFiles(e.target.files);
            e.target.value = "";
          }}
        />
        <input
          ref={folderRef}
          type="file"
          multiple
          // @ts-expect-error webkitdirectory is standard in Chromium/Firefox/Safari
          webkitdirectory=""
          directory=""
          className="hidden"
          onChange={(e) => {
            if (e.target.files) void scanFiles(e.target.files);
            e.target.value = "";
          }}
        />

        <div className="mt-1 flex flex-wrap justify-center gap-3">
          <button
            type="button"
            disabled={scanning}
            onClick={() => inputRef.current?.click()}
            className="pixel-btn-primary px-5 py-2 font-pixel text-[10px]"
          >
            {scanning ? "SCANNING..." : "BROWSE FILES"}
          </button>
          <button
            type="button"
            disabled={scanning}
            onClick={() => folderRef.current?.click()}
            className="pixel-btn inline-flex items-center gap-2 px-4 py-2 font-pixel text-[10px]"
          >
            <FolderOpen size={13} /> BROWSE FOLDER
          </button>
        </div>

        <label className="mt-2 inline-flex items-center gap-2 text-xs text-neutral-400 cursor-pointer">
          <input
            type="checkbox"
            checked={vtConsent}
            onChange={(e) => setVtConsent(e.target.checked)}
            className="accent-white"
          />
          Optional: Check SHA-256 hash against VirusTotal (never uploads file bytes)
        </label>
      </div>

      {error && (
        <div className="pixel-box-strong border-white p-4 text-xs text-white">
          <span className="font-pixel text-[9px]">ERROR // </span>
          {error}
        </div>
      )}

      {/* Results selector if multiple files uploaded */}
      {results.length > 0 && (
        <div className="space-y-4">
          {results.length > 1 && (
            <div className="flex flex-wrap gap-2">
              {results.map((r, i) => (
                <button
                  key={r.scan_id}
                  type="button"
                  onClick={() => setSelectedIdx(i)}
                  className={`px-3 py-1.5 text-xs ${
                    selectedIdx === i ? "pixel-btn-primary font-bold" : "pixel-btn"
                  }`}
                >
                  {r.filename} ({r.classification})
                </button>
              ))}
            </div>
          )}
          <ScanDetailView scan={results[selectedIdx]} />
        </div>
      )}
    </motion.div>
  );
}
