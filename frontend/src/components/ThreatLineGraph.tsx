import { AnimatePresence, motion, MotionConfig } from "framer-motion";
import { useState } from "react";

export interface DistributionPoint {
  name: string;
  count: number;
}

function toPath(points: { x: number; y: number }[]) {
  return points.reduce((path, point, index) => {
    return index === 0 ? `M ${point.x},${point.y}` : `${path} L ${point.x},${point.y}`;
  }, "");
}

function formatDelta(value: number) {
  return `${new Intl.NumberFormat("en", {
    notation: "compact",
    compactDisplay: "short",
    maximumFractionDigits: 1,
  }).format(value)}%`;
}

export function ThreatLineGraph({
  data,
}: {
  data: DistributionPoint[];
}) {
  const safeData =
    data.length > 0
      ? data
      : [
          { name: "CLEAN", count: 0 },
          { name: "SUSPICIOUS", count: 0 },
          { name: "MALICIOUS", count: 0 },
          { name: "UNKNOWN", count: 0 },
        ];

  const maxVal = Math.max(4, ...safeData.map((d) => d.count));
  const width = 600;
  const padX = 70;
  const spanX = width - padX * 2;
  const stepX = safeData.length > 1 ? spanX / (safeData.length - 1) : 0;

  const points = safeData.map((item, index) => ({
    x: safeData.length > 1 ? padX + index * stepX : width / 2,
    y: 230 - (item.count / maxVal) * 170,
    value: item.count,
    label: item.name,
  }));

  const line = toPath(points);
  const firstX = points[0].x;
  const lastX = points[points.length - 1].x;

  const [active, setActive] = useState<number | null>(null);
  const [delta, setDelta] = useState<number | null>(null);

  const onHover = (index: number) => {
    setActive(index);
    if (index > 0) {
      const current = safeData[index].count;
      const previous = safeData[index - 1].count;
      if (previous === 0) {
        setDelta(current === 0 ? 0 : 100);
      } else {
        setDelta(((current - previous) / previous) * 100);
      }
    } else {
      setDelta(null);
    }
  };

  const onLeave = () => {
    setActive(null);
    setDelta(null);
  };

  const negative = delta !== null && delta < 0;
  const tooltip = active !== null ? points[active] : null;
  const hoverWidth = safeData.length > 1 ? stepX : 120;

  return (
    <div className="relative select-none" onPointerLeave={onLeave}>
      <svg width="100%" height="260" viewBox="0 0 600 280" className="overflow-visible">
        <defs>
          <linearGradient id="pgAreaGradient" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="#ffffff" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
          </linearGradient>
        </defs>

        {/* Horizontal dashed grid lines */}
        {[60, 102.5, 145, 187.5, 230].map((y) => (
          <motion.line
            key={y}
            x1={padX - 20}
            y1={y}
            x2={width - padX + 20}
            y2={y}
            stroke="#333333"
            strokeWidth="1"
            strokeDasharray="5,5"
          />
        ))}

        {/* Area fill under line */}
        <motion.path d={`${line} L ${lastX},230 L ${firstX},230 Z`} fill="url(#pgAreaGradient)" />

        {/* Animated monochrome line */}
        <motion.path
          d={line}
          fill="none"
          stroke="#ffffff"
          strokeWidth="2"
          pathLength={1}
          strokeDasharray="1"
          initial={{ strokeDashoffset: 1 }}
          animate={{ strokeDashoffset: 0 }}
          transition={{ duration: 1.1, ease: "easeInOut" }}
        />

        {/* Points + X-axis labels */}
        <motion.g
          initial="hidden"
          animate="visible"
          variants={{
            visible: { transition: { delayChildren: 0.1, staggerChildren: 0.15 } },
          }}
        >
          {points.map((point, index) => (
            <g key={point.label}>
              <motion.rect
                x={point.x - hoverWidth / 2}
                y={0}
                width={hoverWidth}
                height={260}
                fill="transparent"
                onHoverStart={() => onHover(index)}
                style={{ cursor: "pointer" }}
              />
              <motion.circle
                cx={point.x}
                cy={point.y}
                r="6"
                fill="#000000"
                stroke="#ffffff"
                strokeWidth="2"
                animate={active === index ? { scale: 1.5 } : { scale: 1 }}
                variants={{
                  hidden: { scale: 0.5, opacity: 0 },
                  visible: { scale: 1, opacity: 1 },
                }}
              />
              <text
                x={point.x}
                y={262}
                textAnchor="middle"
                fill={active === index ? "#ffffff" : "#a3a3a3"}
                fontSize="10"
                fontFamily="JetBrains Mono, monospace"
              >
                {point.label}
              </text>
            </g>
          ))}
        </motion.g>
      </svg>

      {/* Animated hover tooltip */}
      <AnimatePresence>
        {tooltip && (
          <motion.div
            className="pointer-events-none absolute flex items-center gap-2 border border-white bg-black px-2.5 py-1.5 text-xs text-white shadow-[3px_3px_0px_#333333]"
            initial={{ opacity: 0, scale: 0.7 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: 0.7 }}
            style={{
              left: `${(tooltip.x / width) * 100}%`,
              top: Math.max(8, (tooltip.y / 280) * 260 - 44),
              transform: "translateX(-50%)",
            }}
          >
            <span className="font-bold">
              {tooltip.label}: {tooltip.value}
            </span>
            {delta !== null && (
              <MotionConfig transition={{ type: "spring", visualDuration: 0.5, bounce: 0.2 }}>
                <span className="inline-flex items-center gap-0.5 text-neutral-300">
                  <motion.span
                    initial={{ rotate: negative ? 180 : 0 }}
                    animate={{ rotate: negative ? 180 : 0 }}
                    className="inline-block"
                  >
                    ↑
                  </motion.span>
                  <span>{formatDelta(delta)}</span>
                </span>
              </MotionConfig>
            )}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

export default ThreatLineGraph;
