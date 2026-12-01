import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "./App";

describe("PIXELGUARD Settings Console", () => {
  it("renders settings configuration and YARA rules", async () => {
    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes("/api/settings")) {
        return Promise.resolve({
          ok: true,
          json: async () => ({
            settings: {
              max_file_size_mb: "25",
              enable_yara: "true",
              enable_static_analysis: "true",
              enable_heuristics: "true",
              auto_cleanup_temp: "true",
            },
            vt_api_configured: false,
            database: { path: "./data/pixelguard.db", size_bytes: 1024, total_records: 3 },
            app: { name: "PIXELGUARD", version: "1.0.0" },
          }),
        });
      }
      if (url.includes("/api/scans")) {
        return Promise.resolve({ ok: true, json: async () => [] });
      }
      return Promise.resolve({
        ok: true,
        json: async () => ({
          rules: [{ filename: "eicar_test.yar", content: "rule EICAR_Test_File { condition: true }" }],
          errors: [],
        }),
      });
    }) as unknown as typeof fetch;

    render(<App />);
    expect(screen.getByText("PIXELGUARD // ADMIN PANEL")).toBeInTheDocument();
    expect(await screen.findByText("DATA & HISTORY MANAGEMENT")).toBeInTheDocument();
    expect(await screen.findByText("SCANNER CONFIGURATION")).toBeInTheDocument();
    expect(await screen.findByText("eicar_test.yar")).toBeInTheDocument();
  });
});
