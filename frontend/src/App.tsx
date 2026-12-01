import { History, LayoutDashboard, MousePointer, Upload } from "lucide-react";
import { useState } from "react";
import { BrowserRouter, NavLink, Route, Routes } from "react-router-dom";
import { PixelCursor } from "./components/PixelCursor";
import { DashboardPage } from "./pages/DashboardPage";
import { HistoryPage } from "./pages/HistoryPage";
import { ScanDetailPage } from "./pages/ScanDetailPage";
import { ScannerPage } from "./pages/ScannerPage";

const NAV = [
  { to: "/", label: "DASHBOARD", icon: LayoutDashboard },
  { to: "/scanner", label: "SCANNER", icon: Upload },
  { to: "/history", label: "HISTORY", icon: History },
];

export function AppShell() {
  const [pixelCursor, setPixelCursor] = useState(false);

  return (
    <div className="min-h-screen bg-black text-white">
      <PixelCursor enabled={pixelCursor} />

      <header className="border-b border-neutral-800 bg-black/95">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-3">
            <div>
              <div className="font-pixel text-xs tracking-wider text-white">PIXELGUARD</div>
              <div className="text-[10px] text-neutral-500">REAL-TIME FILE THREAT DETECTION</div>
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-2">
            {NAV.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === "/"}
                  className={({ isActive }) =>
                    `inline-flex items-center gap-1.5 px-3 py-1.5 font-pixel text-[9px] transition-colors ${
                      isActive
                        ? "border border-white bg-white text-black"
                        : "border border-neutral-800 bg-black text-neutral-300 hover:border-white hover:text-white"
                    }`
                  }
                >
                  <Icon size={12} />
                  {item.label}
                </NavLink>
              );
            })}
          </nav>

          <button
            type="button"
            onClick={() => setPixelCursor((v) => !v)}
            className="pixel-btn inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[10px]"
            title="Toggle retro pixel pointer"
          >
            <MousePointer size={12} />
            {pixelCursor ? "PIXEL CURSOR: ON" : "PIXEL CURSOR: OFF"}
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6">
        <Routes>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/scanner" element={<ScannerPage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/history/:scanId" element={<ScanDetailPage />} />
        </Routes>
      </main>
    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AppShell />
    </BrowserRouter>
  );
}
