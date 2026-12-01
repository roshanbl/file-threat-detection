import { motion } from "framer-motion";
import { useState } from "react";
import type { Classification } from "../types";

interface PixelShieldProps {
  state?: "idle" | "scanning" | Classification;
  size?: number;
}

export function PixelShield({ state = "idle", size = 84 }: PixelShieldProps) {
  const [pulseCount, setPulseCount] = useState(0);
  const isCritical = state === "MALICIOUS";
  const isScanning = state === "scanning";

  return (
    <motion.button
      type="button"
      aria-label="Interactive PIXELGUARD Shield"
      onClick={() => setPulseCount((c) => c + 1)}
      whileHover={{ scale: 1.06 }}
      whileTap={{ scale: 0.94 }}
      animate={
        isScanning
          ? { opacity: [1, 0.55, 1] }
          : isCritical
          ? { x: [0, -2, 2, -1, 0] }
          : { opacity: 1 }
      }
      transition={
        isScanning
          ? { repeat: Infinity, duration: 0.9, ease: "linear" }
          : isCritical
          ? { repeat: Infinity, duration: 2.2, repeatDelay: 1.5 }
          : { duration: 0.15 }
      }
      key={pulseCount}
      className="relative inline-flex items-center justify-center border border-neutral-700 bg-black p-3 hover:border-white cursor-pointer"
      title="Click shield to run integrity pulse"
    >
      <svg
        width={size}
        height={size}
        viewBox="0 0 16 16"
        shapeRendering="crispEdges"
        aria-hidden="true"
      >
        {/* Outer shield pixel border */}
        <path
          fill="#ffffff"
          d="M3 1h10v1h1v6h-1v2h-1v2h-2v2H9v1H7v-1H6v-2H4v-2H3V8H2V2h1V1zm1 1v6h1v2h1v2h2v2h1v-2h2v-2h1V8h1V2H4z"
        />
        {/* Inner pixel emblem */}
        {isCritical ? (
          <path
            fill="#ffffff"
            d="M5 4h2v2H5V4zm4 0h2v2H9V4zM7 6h2v2H7V6zm-2 2h2v2H5V8zm4 0h2v2H9V8z"
          />
        ) : state === "SUSPICIOUS" ? (
          <path fill="#ffffff" d="M7 4h2v5H7V4zm0 6h2v2H7v-2z" />
        ) : (
          <path
            fill="#ffffff"
            d="M10 5h2v2h-2V5zM8 7h2v2H8V7zM6 9h2v2H6V9zM4 7h2v2H4V7z"
          />
        )}
      </svg>
    </motion.button>
  );
}
