import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import { ClassificationBadge } from "./components/ClassificationBadge";
import { PixelScannerWindow } from "./components/PixelScannerWindow";

describe("PIXELGUARD UI Components", () => {
  it("renders classification badges accurately", () => {
    render(
      <div>
        <ClassificationBadge classification="CLEAN" />
        <ClassificationBadge classification="MALICIOUS" />
        <ClassificationBadge classification="SUSPICIOUS" />
      </div>
    );
    expect(screen.getByText("[OK] CLEAN")).toBeInTheDocument();
    expect(screen.getByText("[!] MALICIOUS")).toBeInTheDocument();
    expect(screen.getByText("[?] SUSPICIOUS")).toBeInTheDocument();
  });

  it("renders pixel scanner window stage and progress", () => {
    render(<PixelScannerWindow stage="YARA_SCAN" progress={55} isScanning={true} />);
    expect(screen.getByText("STAGE: YARA_SCAN")).toBeInTheDocument();
    expect(screen.getByText("55%")).toBeInTheDocument();
  });

  it("renders navigation shell and dashboard", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        total_scans: 2,
        clean_count: 1,
        suspicious_count: 0,
        malicious_count: 1,
        unknown_count: 0,
        threats_detected: 1,
        recent_scans: [],
        distribution: [
          { name: "CLEAN", count: 1 },
          { name: "MALICIOUS", count: 1 },
        ],
        recent_events: [],
      }),
    }) as unknown as typeof fetch;

    render(<App />);
    expect(screen.getByText("PIXELGUARD")).toBeInTheDocument();
    expect(await screen.findByText("PIXELGUARD COMMAND")).toBeInTheDocument();
  });
});
