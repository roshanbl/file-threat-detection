import type { Classification } from "../types";

export function ClassificationBadge({ classification }: { classification: Classification | string }) {
  const cls = classification.toUpperCase();
  if (cls === "MALICIOUS") {
    return (
      <span className="pixel-glitch inline-block border border-white bg-white px-2 py-0.5 font-pixel text-[9px] text-black">
        [!] MALICIOUS
      </span>
    );
  }
  if (cls === "SUSPICIOUS") {
    return (
      <span className="inline-block border border-white bg-neutral-900 px-2 py-0.5 font-pixel text-[9px] text-white">
        [?] SUSPICIOUS
      </span>
    );
  }
  if (cls === "CLEAN") {
    return (
      <span className="inline-block border border-neutral-600 bg-black px-2 py-0.5 font-pixel text-[9px] text-neutral-200">
        [OK] CLEAN
      </span>
    );
  }
  return (
    <span className="inline-block border border-neutral-700 bg-black px-2 py-0.5 font-pixel text-[9px] text-neutral-400">
      [--] UNKNOWN
    </span>
  );
}
