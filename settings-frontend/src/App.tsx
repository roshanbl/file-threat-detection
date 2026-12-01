import { Database, Radio, RefreshCw, Save, Settings, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { getWsBase, settingsApi, type ScanRecord } from "./api";

export default function App() {
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [vtConfigured, setVtConfigured] = useState(false);
  const [dbInfo, setDbInfo] = useState<Record<string, unknown>>({});
  const [appInfo, setAppInfo] = useState<Record<string, unknown>>({});
  const [rules, setRules] = useState<{ filename: string; content: string }[]>([]);
  const [selectedRuleIdx, setSelectedRuleIdx] = useState(0);
  const [ruleContent, setRuleContent] = useState("");
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [confirmClear, setConfirmClear] = useState(false);
  const [wsStatus, setWsStatus] = useState<"CONNECTING" | "CONNECTED" | "DISCONNECTED">("CONNECTING");
  const [message, setMessage] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadAll = useCallback(async () => {
    try {
      const [s, y, sc] = await Promise.all([
        settingsApi.getSettings(),
        settingsApi.getYaraRules(),
        settingsApi.listScans(),
      ]);
      setSettings((s.settings as Record<string, string>) || {});
      setVtConfigured(Boolean(s.vt_api_configured));
      setDbInfo((s.database as Record<string, unknown>) || {});
      setAppInfo((s.app as Record<string, unknown>) || {});
      setRules(y.rules);
      setScans(sc);
      if (y.rules.length > 0) {
        setRuleContent((prev) => prev || y.rules[0].content);
      }
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Failed to connect to PIXELGUARD backend");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
    const ws = new WebSocket(`${getWsBase()}/ws/monitor`);
    ws.onopen = () => setWsStatus("CONNECTED");
    ws.onclose = () => setWsStatus("DISCONNECTED");
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "scan_completed" || msg.type === "data_changed") {
          void loadAll();
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  }, [loadAll]);

  const saveConfig = async () => {
    setMessage(null);
    await settingsApi.updateSettings({
      max_file_size_mb: Number(settings.max_file_size_mb || 25),
      enable_yara: settings.enable_yara === "true",
      enable_static_analysis: settings.enable_static_analysis === "true",
      enable_heuristics: settings.enable_heuristics === "true",
      auto_cleanup_temp: settings.auto_cleanup_temp === "true",
    });
    setMessage("Scanner settings saved.");
  };

  const saveRule = async () => {
    if (!rules[selectedRuleIdx]) return;
    setMessage(null);
    try {
      const res = await settingsApi.saveYaraRule(rules[selectedRuleIdx].filename, ruleContent);
      setMessage(`Saved ${res.saved} (${res.loaded_rules} rule files active).`);
      await loadAll();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Failed to compile YARA rule");
    }
  };

  const reloadRules = async () => {
    const res = await settingsApi.reloadYara();
    setMessage(`Reloaded ${res.loaded_rules} YARA rule files.`);
  };

  const handleSeed = async () => {
    setMessage(null);
    const res = await settingsApi.seedDemoData();
    setMessage(`Added ${res.seeded} sample threat records. Dashboard updated in real time.`);
    await loadAll();
  };

  const handleClearAll = async () => {
    setMessage(null);
    await settingsApi.clearAllData();
    setConfirmClear(false);
    setMessage("Deleted all scan history, threat detections, and file records.");
    await loadAll();
  };

  const handleDeleteOne = async (scanId: string, filename: string) => {
    setMessage(null);
    await settingsApi.deleteScan(scanId);
    setMessage(`Deleted record: ${filename}`);
    await loadAll();
  };

  return (
    <div className="min-h-screen bg-black text-white">
      <header className="border-b border-neutral-800 bg-black/95">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="border border-white bg-white p-1.5 text-black">
              <Settings size={16} />
            </div>
            <div>
              <div className="font-pixel text-xs tracking-wider text-white">PIXELGUARD // ADMIN PANEL</div>
              <div className="text-[10px] text-neutral-500">REAL-TIME DATA, SETTINGS &amp; YARA CONSOLE</div>
            </div>
          </div>
          <div className="inline-flex items-center gap-2 border border-neutral-700 px-2.5 py-1 font-pixel text-[9px] text-neutral-300">
            <Radio size={12} className={wsStatus === "CONNECTED" ? "animate-pulse text-white" : "text-neutral-500"} />
            WS: {wsStatus}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-6">
        {message && (
          <div className="pixel-box-strong p-3 text-xs text-white">
            STATUS // {message}
          </div>
        )}

        {loading ? (
          <div className="pixel-box p-8 text-center font-pixel text-[10px] text-neutral-400">
            LOADING ADMIN PANEL...
          </div>
        ) : (
          <>
            {/* Data & History Management */}
            <div className="pixel-box-strong space-y-4 p-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="font-pixel text-[10px] text-white">DATA &amp; HISTORY MANAGEMENT</h2>
                  <p className="mt-1 text-neutral-400">
                    Add sample/demo scan records or wipe all history &amp; telemetry across the live webpage in real time.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => void handleSeed()}
                    className="pixel-btn-primary inline-flex items-center gap-2 px-4 py-2 font-pixel text-[9px]"
                  >
                    <Database size={13} /> + ADD DEMO DATA (12)
                  </button>

                  {!confirmClear ? (
                    <button
                      type="button"
                      onClick={() => setConfirmClear(true)}
                      className="pixel-btn inline-flex items-center gap-2 px-4 py-2 font-pixel text-[9px]"
                    >
                      <Trash2 size={13} /> DELETE ALL DATA
                    </button>
                  ) : (
                    <div className="inline-flex items-center gap-2 border border-white bg-neutral-950 px-3 py-1.5">
                      <span className="font-pixel text-[9px] text-white">CONFIRM WIPE?</span>
                      <button
                        type="button"
                        onClick={() => void handleClearAll()}
                        className="pixel-btn-primary px-2.5 py-1 font-pixel text-[9px]"
                      >
                        YES, DELETE
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmClear(false)}
                        className="pixel-btn px-2.5 py-1 font-pixel text-[9px]"
                      >
                        CANCEL
                      </button>
                    </div>
                  )}
                </div>
              </div>

              {/* Live Scan Records Table */}
              <div className="border-t border-neutral-800 pt-4">
                <div className="mb-2 flex items-center justify-between text-neutral-400">
                  <span className="font-pixel text-[9px] text-white">LIVE SCAN RECORDS ({scans.length})</span>
                  <span>STORED IN SQLITE</span>
                </div>
                {scans.length === 0 ? (
                  <p className="py-3 text-neutral-500">Database is empty. Upload files or click + ADD DEMO DATA.</p>
                ) : (
                  <div className="max-h-56 overflow-y-auto border border-neutral-800">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-neutral-800 bg-neutral-950 text-neutral-400">
                        <tr>
                          <th className="px-3 py-2">FILENAME</th>
                          <th className="px-3 py-2">TYPE</th>
                          <th className="px-3 py-2">CLASSIFICATION</th>
                          <th className="px-3 py-2">SCORE</th>
                          <th className="px-3 py-2 text-right">ACTION</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-neutral-900">
                        {scans.map((s) => (
                          <tr key={s.scan_id} className="hover:bg-neutral-950">
                            <td className="px-3 py-2 font-bold text-white">{s.filename}</td>
                            <td className="px-3 py-2 text-neutral-300">{s.detected_type}</td>
                            <td className="px-3 py-2 text-white">{s.classification}</td>
                            <td className="px-3 py-2 text-neutral-300">{s.threat_score}/100</td>
                            <td className="px-3 py-2 text-right">
                              <button
                                type="button"
                                onClick={() => void handleDeleteOne(s.scan_id, s.filename)}
                                className="pixel-btn px-2 py-1 text-[10px]"
                              >
                                DELETE
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>

            <div className="grid gap-6 lg:grid-cols-2">
              {/* Scanner Config */}
              <div className="pixel-box space-y-4 p-5 text-xs">
                <h2 className="font-pixel text-[10px] text-white">SCANNER CONFIGURATION</h2>

                <div>
                  <label className="block text-neutral-400">MAX FILE SIZE (MB)</label>
                  <input
                    type="number"
                    min={1}
                    max={100}
                    value={settings.max_file_size_mb || "25"}
                    onChange={(e) => setSettings({ ...settings, max_file_size_mb: e.target.value })}
                    className="mt-1 w-32 border border-neutral-700 bg-black px-3 py-1.5 text-white"
                  />
                </div>

                {[
                  ["enable_yara", "Enable YARA Signature Engine"],
                  ["enable_static_analysis", "Enable Static Header & Structure Analysis"],
                  ["enable_heuristics", "Enable Heuristic Threat Scoring"],
                  ["auto_cleanup_temp", "Auto-Cleanup Temporary Uploaded Files"],
                ].map(([key, label]) => (
                  <label key={key} className="flex items-center gap-2 text-neutral-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={settings[key] === "true"}
                      onChange={(e) => setSettings({ ...settings, [key]: e.target.checked ? "true" : "false" })}
                      className="accent-white"
                    />
                    {label}
                  </label>
                ))}

                <button type="button" onClick={() => void saveConfig()} className="pixel-btn-primary inline-flex items-center gap-2 px-4 py-2 font-pixel text-[9px]">
                  <Save size={13} /> SAVE SETTINGS
                </button>
              </div>

              {/* Database & External API Info */}
              <div className="pixel-box space-y-4 p-5 text-xs">
                <h2 className="font-pixel text-[10px] text-white">SYSTEM &amp; API INFORMATION</h2>
                <div className="space-y-2 text-neutral-300">
                  <p><span className="text-neutral-500">APPLICATION:</span> {String(appInfo.name ?? "PIXELGUARD")} v{String(appInfo.version ?? "1.0.0")}</p>
                  <p><span className="text-neutral-500">VIRUSTOTAL API KEY:</span> {vtConfigured ? "CONFIGURED (SERVER ENV)" : "NOT CONFIGURED (SET VT_API_KEY)"}</p>
                  <p><span className="text-neutral-500">DATABASE PATH:</span> {String(dbInfo.path ?? "-")}</p>
                  <p><span className="text-neutral-500">DATABASE SIZE:</span> {String(dbInfo.size_bytes ?? 0)} bytes</p>
                  <p><span className="text-neutral-500">STORED SCAN RECORDS:</span> {String(dbInfo.total_records ?? 0)}</p>
                </div>
              </div>
            </div>

            {/* YARA Rule Management */}
            <div className="pixel-box space-y-4 p-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-pixel text-[10px] text-white">YARA RULE MANAGEMENT</h2>
                <button type="button" onClick={() => void reloadRules()} className="pixel-btn inline-flex items-center gap-2 px-3 py-1.5">
                  <RefreshCw size={13} /> RELOAD ALL
                </button>
              </div>

              <div className="flex flex-wrap gap-2">
                {rules.map((r, idx) => (
                  <button
                    key={r.filename}
                    type="button"
                    onClick={() => {
                      setSelectedRuleIdx(idx);
                      setRuleContent(r.content);
                    }}
                    className={`px-3 py-1.5 ${selectedRuleIdx === idx ? "pixel-btn-primary font-bold" : "pixel-btn"}`}
                  >
                    {r.filename}
                  </button>
                ))}
              </div>

              <textarea
                rows={12}
                value={ruleContent}
                onChange={(e) => setRuleContent(e.target.value)}
                className="w-full border border-neutral-700 bg-neutral-950 p-3 font-mono text-xs text-white outline-none focus:border-white"
              />

              <button type="button" onClick={() => void saveRule()} className="pixel-btn-primary inline-flex items-center gap-2 px-4 py-2 font-pixel text-[9px]">
                <Save size={13} /> SAVE &amp; COMPILE RULE
              </button>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
