import { useEffect, useState } from "react";

export function PixelCursor({ enabled }: { enabled: boolean }) {
  const [pos, setPos] = useState({ x: -100, y: -100 });
  const [down, setDown] = useState(false);

  useEffect(() => {
    if (!enabled) {
      document.body.classList.remove("pixel-cursor-active");
      return;
    }
    document.body.classList.add("pixel-cursor-active");
    const onMove = (e: MouseEvent) => setPos({ x: e.clientX, y: e.clientY });
    const onDown = () => setDown(true);
    const onUp = () => setDown(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mousedown", onDown);
    window.addEventListener("mouseup", onUp);
    return () => {
      document.body.classList.remove("pixel-cursor-active");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("mouseup", onUp);
    };
  }, [enabled]);

  if (!enabled) return null;

  return (
    <div
      style={{ transform: `translate3d(${pos.x}px, ${pos.y}px, 0) scale(${down ? 0.85 : 1})` }}
      className="pointer-events-none fixed left-0 top-0 z-[9999]"
      aria-hidden="true"
    >
      <svg width="20" height="20" viewBox="0 0 12 12" shapeRendering="crispEdges">
        <path
          fill="#ffffff"
          stroke="#000000"
          strokeWidth="0.7"
          d="M1 1h2v2h2v2h2v2H5v2H3v2H1V1z"
        />
      </svg>
    </div>
  );
}
