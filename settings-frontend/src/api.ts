const API_BASE = import.meta.env.VITE_API_URL || "";

export function getWsBase(): string {
  if (import.meta.env.VITE_WS_URL) return import.meta.env.VITE_WS_URL;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}`;
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, init);
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const j = await res.json();
      msg = j.detail || j.message || msg;
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export interface ScanRecord {
  scan_id: string;
  filename: string;
  detected_type: string;
  file_size: number;
  classification: string;
  threat_score: number;
  analyzed_at: string;
}

export const settingsApi = {
  getSettings: () => req<Record<string, unknown>>("/api/settings"),
  updateSettings: (payload: Record<string, unknown>) =>
    req<Record<string, unknown>>("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  getYaraRules: () =>
    req<{ rules: { filename: string; content: string }[]; errors: string[] }>("/api/yara/rules"),
  saveYaraRule: (filename: string, content: string) =>
    req<{ saved: string; loaded_rules: number }>("/api/yara/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ filename, content }),
    }),
  reloadYara: () =>
    req<{ loaded_rules: number; errors: string[] }>("/api/yara/reload", { method: "POST" }),
  listScans: () => req<ScanRecord[]>("/api/scans?limit=50"),
  deleteScan: (scanId: string) =>
    req<{ deleted: string }>(`/api/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" }),
  clearAllData: () =>
    req<{ cleared: boolean }>("/api/admin/data", { method: "DELETE" }),
  seedDemoData: () =>
    req<{ seeded: number }>("/api/admin/seed", { method: "POST" }),
};
