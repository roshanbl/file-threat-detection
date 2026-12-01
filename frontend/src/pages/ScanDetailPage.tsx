import { ArrowLeft } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { api } from "../api";
import { ScanDetailView } from "../components/ScanDetailView";
import type { ScanResult } from "../types";

export function ScanDetailPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const navigate = useNavigate();
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;
    api
      .getScan(scanId)
      .then(setScan)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load scan"));
  }, [scanId]);

  return (
    <div className="space-y-4">
      <button
        type="button"
        onClick={() => navigate("/history")}
        className="pixel-btn inline-flex items-center gap-2 px-3 py-1.5 text-xs"
      >
        <ArrowLeft size={14} /> BACK TO HISTORY
      </button>

      {error ? (
        <div className="pixel-box-strong p-5 text-xs text-white">{error}</div>
      ) : !scan ? (
        <div className="pixel-box p-8 text-center font-pixel text-[10px] text-neutral-400">
          LOADING SCAN REPORT...
        </div>
      ) : (
        <ScanDetailView scan={scan} />
      )}
    </div>
  );
}
