import { motion } from "framer-motion";

interface PixelScannerWindowProps {
  title?: string;
  stage: string;
  progress: number; // 0..100
  isScanning: boolean;
  showParticles?: boolean;
}

const SEGMENTS = 14;

export function PixelScannerWindow({
  title = "PIXELGUARD.EXE // ENGINE",
  stage,
  progress,
  isScanning,
  showParticles = false,
}: PixelScannerWindowProps) {
  const filled = Math.round((Math.min(100, Math.max(0, progress)) / 100) * SEGMENTS);

  return (
    <div className="border-2 border-white bg-black shadow-[6px_6px_0px_#262626]">
      {/* Classic retro OS title bar */}
      <div className="flex items-center justify-between border-b-2 border-white bg-white px-3 py-1.5 text-black">
        <span className="font-pixel text-[10px] tracking-wider">{title}</span>
        <div className="flex items-center gap-1.5 font-mono text-xs font-bold">
          <span className="inline-flex h-4 w-4 items-center justify-center border border-black">_</span>
          <span className="inline-flex h-4 w-4 items-center justify-center border border-black">□</span>
          <span className="inline-flex h-4 w-4 items-center justify-center border border-black">×</span>
        </div>
      </div>

      {/* Inner dark transfer stage */}
      <div className="relative overflow-hidden bg-[#0a0a0a] px-6 py-8">
        <div className="mx-auto flex max-w-md items-center justify-between gap-4">
          {/* Source pixel folder */}
          <svg width="72" height="60" viewBox="0 0 18 15" shapeRendering="crispEdges" aria-hidden="true">
            <path fill="#ffffff" d="M1 2h6v2h10v9H1V2zm1 3v7h14V5H2z" />
            <rect x="6" y="1" width="3" height="4" fill="#000000" />
            <rect x="6" y="1" width="3" height="3" fill="#ffffff" />
          </svg>

          {/* Flying pixel file blocks during active scan */}
          <div className="relative flex h-12 flex-1 items-center justify-center">
            {isScanning ? (
              <>
                {[0, 1, 2].map((idx) => (
                  <motion.div
                    key={idx}
                    initial={{ x: -50, opacity: 0 }}
                    animate={{ x: 50, opacity: [0, 1, 1, 0] }}
                    transition={{
                      repeat: Infinity,
                      duration: 1.2,
                      delay: idx * 0.35,
                      ease: "linear",
                    }}
                    className="absolute h-5 w-4 border-2 border-white bg-black"
                  >
                    <div className="mx-0.5 mt-1 h-0.5 bg-white" />
                    <div className="mx-0.5 mt-1 h-0.5 bg-white" />
                  </motion.div>
                ))}
              </>
            ) : (
              <div className="h-0.5 w-full border-t border-dashed border-neutral-600" />
            )}

            {/* Pixel particles burst on clean scan */}
            {showParticles && (
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                {[-28, -14, 0, 14, 28].map((dx, i) => (
                  <motion.span
                    key={i}
                    initial={{ x: 0, y: 0, opacity: 1 }}
                    animate={{ x: dx * 1.4, y: (i % 2 === 0 ? -1 : 1) * 20, opacity: 0 }}
                    transition={{ duration: 0.9, ease: "easeOut" }}
                    className="absolute h-2 w-2 bg-white"
                  />
                ))}
              </div>
            )}
          </div>

          {/* Destination pixel folder */}
          <svg width="72" height="60" viewBox="0 0 18 15" shapeRendering="crispEdges" aria-hidden="true">
            <path fill="#ffffff" d="M1 2h6v2h10v9H1V2zm1 3v7h14V5H2z" />
          </svg>
        </div>

        {/* Segmented pixel progress bar */}
        <div className="mx-auto mt-6 max-w-md">
          <div className="flex items-center gap-1 border-2 border-white bg-black p-1.5">
            {Array.from({ length: SEGMENTS }).map((_, i) => (
              <div
                key={i}
                className={`h-4 flex-1 transition-colors ${
                  i < filled ? "bg-white" : "bg-neutral-900"
                }`}
              />
            ))}
          </div>
          <div className="mt-2 flex items-center justify-between text-xs text-neutral-300">
            <span className="font-pixel text-[9px] uppercase tracking-wider">
              STAGE: {stage}
            </span>
            <span className="font-mono">{progress}%</span>
          </div>
        </div>
      </div>
    </div>
  );
}
