import type { DashboardData, ScanResult, ScanSummary } from "./types";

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

export const api = {
  health: () => req<Record<string, unknown>>("/api/health"),
  dashboard: () => req<DashboardData>("/api/dashboard"),
  listScans: (params: { search?: string; classification?: string; sort_by?: string; sort_dir?: string }) => {
    const q = new URLSearchParams();
    if (params.search) q.set("search", params.search);
    if (params.classification && params.classification !== "ALL") q.set("classification", params.classification);
    if (params.sort_by) q.set("sort_by", params.sort_by);
    if (params.sort_dir) q.set("sort_dir", params.sort_dir);
    return req<ScanSummary[]>(`/api/scans?${q.toString()}`);
  },
  getScan: (scanId: string) => req<ScanResult>(`/api/scans/${encodeURIComponent(scanId)}`),
  uploadScan: async (file: File, scanId: string, vtConsent: boolean): Promise<ScanResult> => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("scan_id", scanId);
    fd.append("vt_consent", String(vtConsent));
    return req<ScanResult>("/api/scans/upload", { method: "POST", body: fd });
  },
  cancelScan: (scanId: string) =>
    req<{ scan_id: string; cancel_requested: boolean }>(`/api/scans/${encodeURIComponent(scanId)}/cancel`, {
      method: "POST",
    }),
  activeScans: () => req<{ active_scans: Record<string, unknown>[] }>("/api/monitor/active"),
  getSettings: () => req<Record<string, unknown>>("/api/settings"),
  updateSettings: (payload: Record<string, unknown>) =>
    req<Record<string, unknown>>("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  getYaraRules: () => req<{ rules: { filename: string; content: string }[]; errors: string[] }>("/api/yara/rules"),
  saveYaraRule: (filename: string, content: string) =>
    req<{ saved: string; loaded_rules: number }>("/api/yara/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ filename, content }),
    }),
  reloadYara: () => req<{ loaded_rules: number; errors: string[] }>("/api/yara/reload", { method: "POST" }),
  reportJsonUrl: (scanId: string) => `${API_BASE}/api/scans/${encodeURIComponent(scanId)}/report.json`,
  reportPdfUrl: (scanId: string) => `${API_BASE}/api/scans/${encodeURIComponent(scanId)}/report.pdf`,
};
