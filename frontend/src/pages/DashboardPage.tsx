import { motion } from "framer-motion";
import { Activity, AlertTriangle, FileCheck2, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, getWsBase } from "../api";
import { ClassificationBadge } from "../components/ClassificationBadge";
import MetricsBoard from "../components/MetricsBoard";
import { PixelShield } from "../components/PixelShield";
import { ThreatLineGraph } from "../components/ThreatLineGraph";
import type { DashboardData } from "../types";

export function DashboardPage() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  const load = async () => {
    try {
      const d = await api.dashboard();
      setData(d);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load dashboard");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    const ws = new WebSocket(`${getWsBase()}/ws/monitor`);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "scan_completed" || msg.type === "data_changed") {
          void load();
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  }, []);

  if (loading) {
    return (
      <div className="pixel-box p-8 text-center font-pixel text-xs text-neutral-400">
        INITIALIZING PIXELGUARD TELEMETRY...
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="pixel-box-strong p-6 text-sm text-white">
        <p className="font-pixel text-xs">ERR // BACKEND UNREACHABLE</p>
        <p className="mt-2 text-neutral-400">{error}</p>
        <button type="button" onClick={() => void load()} className="pixel-btn mt-4 px-4 py-2 text-xs">
          RETRY
        </button>
      </div>
    );
  }

  const shieldState =
    data.malicious_count > 0 ? "MALICIOUS" : data.suspicious_count > 0 ? "SUSPICIOUS" : "CLEAN";

  const cards = [
    {
      label: "TOTAL SCANNED",
      value: data.total_scans,
      icon: Activity,
      filter: "ALL",
    },
    {
      label: "THREATS DETECTED",
      value: data.threats_detected,
      icon: ShieldAlert,
      filter: "MALICIOUS",
    },
    {
      label: "SAFE FILES",
      value: data.clean_count,
      icon: FileCheck2,
      filter: "CLEAN",
    },
    {
      label: "SUSPICIOUS",
      value: data.suspicious_count,
      icon: AlertTriangle,
      filter: "SUSPICIOUS",
    },
    {
      label: "CRITICAL (MALICIOUS)",
      value: data.malicious_count,
      icon: ShieldAlert,
      filter: "MALICIOUS",
    },
  ];

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-6">
      {/* Top Banner + Interactive Pixel Shield */}
      <div className="pixel-box-strong flex flex-wrap items-center justify-between gap-6 p-5">
        <div className="space-y-2">
          <div className="font-pixel text-[10px] text-neutral-400">SYSTEM STATUS // REAL-TIME ENGINE</div>
          <h1 className="font-pixel text-lg text-white md:text-xl">PIXELGUARD COMMAND</h1>
          <p className="max-w-xl text-xs text-neutral-400">
            Monochrome static, YARA, hash, and heuristic file threat analysis. Click any stat card to filter scan history.
          </p>
          <div className="flex flex-wrap gap-3 pt-1">
            <button
              type="button"
              onClick={() => navigate("/scanner")}
              className="pixel-btn-primary px-4 py-2 font-pixel text-[10px]"
            >
              + SCAN FILES
            </button>
          </div>
        </div>
        <div className="flex flex-col items-center gap-2">
          <PixelShield state={shieldState} size={76} />
          <span className="font-pixel text-[9px] text-neutral-400">SHIELD: {shieldState}</span>
        </div>
      </div>

      {/* Interactive Statistics Cards */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <motion.button
              key={c.label}
              type="button"
              whileHover={{ y: -2 }}
              onClick={() => navigate(`/history?classification=${c.filter}`)}
              className="pixel-box flex flex-col justify-between p-4 text-left hover:border-white cursor-pointer"
            >
              <div className="flex items-center justify-between text-neutral-400">
                <span className="font-pixel text-[8px] leading-relaxed">{c.label}</span>
                <Icon size={15} />
              </div>
              <div className="mt-3 font-pixel text-2xl text-white">{c.value}</div>
            </motion.button>
          );
        })}
      </div>

      {/* Threat Distribution Chart + Live Activity Feed */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="pixel-box p-5">
          <h2 className="font-pixel text-[10px] text-white">THREAT DISTRIBUTION</h2>
          <div className="mt-4 w-full">
            <ThreatLineGraph data={data.distribution} />
          </div>
        </div>

        <MetricsBoard
          title="PIXELGUARD"
          label="SECURITY EVENT LOG"
          metric="files scanned"
          data={data.metrics_board}
        />
      </div>

      {/* Recent Files Table */}
      <div className="pixel-box p-5">
        <div className="flex items-center justify-between">
          <h2 className="font-pixel text-[10px] text-white">RECENTLY SCANNED FILES</h2>
          <button
            type="button"
            onClick={() => navigate("/history")}
            className="pixel-btn px-3 py-1 text-[11px]"
          >
            VIEW ALL
          </button>
        </div>

        {data.recent_scans.length === 0 ? (
          <p className="mt-4 text-xs text-neutral-500">No files scanned yet.</p>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-neutral-700 text-neutral-400">
                <tr>
                  <th className="py-2 pr-4">FILE</th>
                  <th className="py-2 pr-4">TYPE</th>
                  <th className="py-2 pr-4">SIZE</th>
                  <th className="py-2 pr-4">CLASSIFICATION</th>
                  <th className="py-2 pr-4">SCORE</th>
                  <th className="py-2">TIMESTAMP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-900">
                {data.recent_scans.map((s) => (
                  <tr
                    key={s.scan_id}
                    onClick={() => navigate(`/history/${s.scan_id}`)}
                    className="hover:bg-neutral-950 cursor-pointer"
                  >
                    <td className="py-2.5 pr-4 font-bold text-white">{s.filename}</td>
                    <td className="py-2.5 pr-4 text-neutral-300">{s.detected_type}</td>
                    <td className="py-2.5 pr-4 text-neutral-400">{s.file_size} B</td>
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
