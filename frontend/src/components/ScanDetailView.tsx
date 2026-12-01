import { ChevronDown, ChevronRight, Download, FileText } from "lucide-react";
import { useState } from "react";
import { api } from "../api";
import type { ScanResult } from "../types";
import { ClassificationBadge } from "./ClassificationBadge";

export function ScanDetailView({ scan }: { scan: ScanResult }) {
  const [techOpen, setTechOpen] = useState(false);

  return (
    <div className="space-y-4">
      {/* Header summary */}
      <div className="pixel-box-strong p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-3">
              <ClassificationBadge classification={scan.classification} />
              <span className="font-pixel text-xs text-neutral-400">
                SCORE: {scan.threat_score}/100
              </span>
            </div>
            <h2 className="mt-3 text-lg font-bold text-white break-all">{scan.filename}</h2>
            <p className="mt-1 text-xs text-neutral-400">
              {scan.detected_type} · {scan.mime_type} · {scan.file_size.toLocaleString()} bytes · {scan.scan_duration_ms} ms
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <a
              href={api.reportJsonUrl(scan.scan_id)}
              className="pixel-btn inline-flex items-center gap-2 px-3 py-2 text-xs"
            >
              <Download size={14} /> JSON REPORT
            </a>
            <a
              href={api.reportPdfUrl(scan.scan_id)}
              className="pixel-btn-primary inline-flex items-center gap-2 px-3 py-2 text-xs font-bold"
            >
              <FileText size={14} /> PDF REPORT
            </a>
          </div>
        </div>

        <div className="mt-4 border-t border-neutral-800 pt-3 text-sm text-neutral-200">
          <span className="font-pixel text-[9px] text-neutral-400">CLASSIFICATION REASON // </span>
          {scan.explanation}
        </div>
      </div>

      {/* Hashes & Core Metadata */}
      <div className="pixel-box grid gap-3 p-4 text-xs md:grid-cols-2">
        <div>
          <span className="text-neutral-500">SHA-256</span>
          <p className="mt-0.5 break-all font-mono text-white">{scan.sha256}</p>
        </div>
        <div>
          <span className="text-neutral-500">MD5</span>
          <p className="mt-0.5 break-all font-mono text-white">{scan.md5}</p>
        </div>
        <div>
          <span className="text-neutral-500">ANALYSIS TIMESTAMP</span>
          <p className="mt-0.5 text-neutral-300">{new Date(scan.analyzed_at).toLocaleString()}</p>
        </div>
        <div>
          <span className="text-neutral-500">VIRUSTOTAL REPUTATION</span>
          <p className="mt-0.5 text-neutral-300">
            {scan.vt_status}
            {scan.vt_status === "COMPLETED" &&
              ` (malicious=${String(scan.vt_result.malicious ?? 0)}, suspicious=${String(scan.vt_result.suspicious ?? 0)})`}
          </p>
        </div>
      </div>

      {/* YARA Matches */}
      <div className="pixel-box p-4">
        <h3 className="font-pixel text-[10px] text-white">
          YARA RULE MATCHES ({scan.yara_matches.length})
        </h3>
        {scan.yara_matches.length === 0 ? (
          <p className="mt-2 text-xs text-neutral-500">No YARA rules matched.</p>
        ) : (
          <ul className="mt-3 space-y-2">
            {scan.yara_matches.map((m, idx) => (
              <li key={idx} className="border border-neutral-800 bg-neutral-950 p-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-white">{m.rule_name}</span>
                  <span className="border border-neutral-600 px-1.5 py-0.5 text-[10px]">
                    {m.severity}
                  </span>
                </div>
                <p className="mt-1 text-neutral-300">{m.description}</p>
                {m.matched_strings.length > 0 && (
                  <p className="mt-1 text-neutral-500">
                    Strings: {m.matched_strings.join(", ")}
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* Heuristic & Static Indicators */}
      <div className="pixel-box p-4">
        <h3 className="font-pixel text-[10px] text-white">
          DETECTED INDICATORS ({scan.indicators.length})
        </h3>
        {scan.indicators.length === 0 ? (
          <p className="mt-2 text-xs text-neutral-500">No suspicious indicators found.</p>
        ) : (
          <ul className="mt-3 space-y-2">
            {scan.indicators.map((ind, idx) => (
              <li key={idx} className="border border-neutral-800 bg-neutral-950 p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-white">
                    [{ind.category}] {ind.indicator}
                  </span>
                  <span className="text-neutral-300">
                    {ind.severity} (+{ind.score_impact})
                  </span>
                </div>
                <p className="mt-1 text-neutral-400">{ind.description}</p>
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* Expandable Technical Analysis */}
      <div className="pixel-box p-4">
        <button
          type="button"
          onClick={() => setTechOpen((v) => !v)}
          className="flex w-full items-center justify-between text-left font-pixel text-[10px] text-white cursor-pointer"
        >
          <span>TECHNICAL METADATA &amp; STATIC STRUCTURE</span>
          {techOpen ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        </button>
        {techOpen && (
          <pre className="mt-3 overflow-x-auto border border-neutral-800 bg-neutral-950 p-3 text-xs text-neutral-300">
            {JSON.stringify(scan.metadata, null, 2)}
          </pre>
        )}
      </div>
    </div>
  );
}
