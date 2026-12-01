import { motion } from "framer-motion";
import { Search } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api, getWsBase } from "../api";
import { ClassificationBadge } from "../components/ClassificationBadge";
import type { ScanSummary } from "../types";

export function HistoryPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [search, setSearch] = useState(searchParams.get("search") || "");
  const [classification, setClassification] = useState(searchParams.get("classification") || "ALL");
  const [sortBy, setSortBy] = useState("date");
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  useEffect(() => {
    setClassification(searchParams.get("classification") || "ALL");
  }, [searchParams]);

  const fetchScans = useCallback(async () => {
    setLoading(true);
    try {
      const rows = await api.listScans({ search, classification, sort_by: sortBy });
      setScans(rows);
    } finally {
      setLoading(false);
    }
  }, [search, classification, sortBy]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void fetchScans();
    }, 150);
    return () => clearTimeout(timer);
  }, [fetchScans]);

  useEffect(() => {
    const ws = new WebSocket(`${getWsBase()}/ws/monitor`);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "scan_completed" || msg.type === "data_changed") {
          void fetchScans();
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  }, [fetchScans]);

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-5">
      <div>
        <h1 className="font-pixel text-base text-white">FILE SCAN HISTORY</h1>
        <p className="mt-1 text-xs text-neutral-400">
          Persistent SQLite archive of all scanned files, hashes, and classifications.
        </p>
      </div>

      {/* Filters */}
      <div className="pixel-box flex flex-wrap items-center gap-3 p-4 text-xs">
        <div className="relative flex-1 min-w-[200px]">
          <Search size={14} className="absolute left-3 top-2.5 text-neutral-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search filename, SHA-256, or MD5..."
            className="w-full border border-neutral-700 bg-black py-2 pl-9 pr-3 text-white outline-none focus:border-white"
          />
        </div>

        <select
          aria-label="Filter by classification"
          value={classification}
          onChange={(e) => {
            setClassification(e.target.value);
            setSearchParams(e.target.value === "ALL" ? {} : { classification: e.target.value });
          }}
          className="border border-neutral-700 bg-black px-3 py-2 text-white outline-none focus:border-white"
        >
          <option value="ALL">ALL CLASSIFICATIONS</option>
          <option value="CLEAN">CLEAN</option>
          <option value="SUSPICIOUS">SUSPICIOUS</option>
          <option value="MALICIOUS">MALICIOUS</option>
          <option value="UNKNOWN">UNKNOWN</option>
        </select>

        <select
          aria-label="Sort by"
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
          className="border border-neutral-700 bg-black px-3 py-2 text-white outline-none focus:border-white"
        >
          <option value="date">SORT: NEWEST</option>
          <option value="severity">SORT: HIGHEST THREAT</option>
          <option value="filename">SORT: FILENAME (A-Z)</option>
        </select>
      </div>

      {/* Table */}
      <div className="pixel-box p-4">
        {loading ? (
          <p className="py-6 text-center font-pixel text-[10px] text-neutral-400">LOADING HISTORY...</p>
        ) : scans.length === 0 ? (
          <p className="py-6 text-center text-xs text-neutral-500">No matching scan records found.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-neutral-700 text-neutral-400">
                <tr>
                  <th className="py-2 pr-4">FILENAME</th>
                  <th className="py-2 pr-4">TYPE</th>
                  <th className="py-2 pr-4">SHA-256</th>
                  <th className="py-2 pr-4">STATUS</th>
                  <th className="py-2 pr-4">SCORE</th>
                  <th className="py-2">SCANNED AT</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-900">
                {scans.map((s) => (
                  <tr
                    key={s.scan_id}
                    onClick={() => navigate(`/history/${s.scan_id}`)}
                    className="hover:bg-neutral-950 cursor-pointer"
                  >
                    <td className="py-2.5 pr-4 font-bold text-white">{s.filename}</td>
                    <td className="py-2.5 pr-4 text-neutral-300">{s.detected_type}</td>
                    <td className="py-2.5 pr-4 font-mono text-neutral-400">
                      {s.sha256 ? `${s.sha256.slice(0, 16)}...` : "-"}
                    </td>
                    <td className="py-2.5 pr-4">
                      <ClassificationBadge classification={s.classification} />
                    </td>
                    <td className="py-2.5 pr-4 text-white">{s.threat_score}/100</td>
                    <td className="py-2.5 text-neutral-400">{new Date(s.analyzed_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </motion.div>
  );
}
