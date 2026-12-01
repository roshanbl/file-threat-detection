import * as React from "react";

const S = 40;
const C = Math.cos(Math.PI / 6);
const H = 0.5;

const P = (x: number, y: number, z: number): [number, number] => [
  (x - y) * C * S,
  (x + y) * H * S - z * S,
];

const pts = (list: [number, number, number][]) =>
  list.map(([x, y, z]) => P(x, y, z).join(",")).join(" ");

const topPlane = (x: number, y: number, z: number) => {
  const [px, py] = P(x, y, z);
  return `matrix(${C * S} ${H * S} ${-C * S} ${H * S} ${px} ${py})`;
};

const frontPlane = (x: number, y: number, zTop: number) => {
  const [px, py] = P(x, y, zTop);
  return `matrix(${C * S} ${H * S} 0 ${S} ${px} ${py})`;
};

const LINE = "#8c8c8c";
const LINE_SOFT = "#5a5a5a";
const TOP = "#262626";
const SIDE = "#1b1b1b";

function TopRect({
  x,
  y,
  z,
  w,
  d,
  r = 0,
  fill,
  stroke,
}: {
  x: number;
  y: number;
  z: number;
  w: number;
  d: number;
  r?: number;
  fill: string;
  stroke: string;
}) {
  return (
    <g transform={topPlane(x, y, z)}>
      <rect
        width={w}
        height={d}
        rx={r}
        fill={fill}
        stroke={stroke}
        strokeWidth={1}
        vectorEffect="non-scaling-stroke"
      />
    </g>
  );
}

function Slab({
  x,
  y,
  z,
  w,
  d,
  h,
  r = 0,
  top = TOP,
  side = SIDE,
  line = LINE,
}: {
  x: number;
  y: number;
  z: number;
  w: number;
  d: number;
  h: number;
  r?: number;
  top?: string;
  side?: string;
  line?: string;
}) {
  const n = Math.max(2, Math.round(h / 0.05));
  const k = r * Math.SQRT1_2;
  const lx = x + r - k;
  const ly = y + d - r + k;
  const rx = x + w - r + k;
  const ry = y + r - k;
  const [lx0, ly0] = P(lx, ly, z);
  const [, ly1] = P(lx, ly, z + h);
  const [rx0, ry0] = P(rx, ry, z);
  const [, ry1] = P(rx, ry, z + h);

  return (
    <g>
      {Array.from({ length: n }, (_, i) => (
        <TopRect
          key={i}
          x={x}
          y={y}
          z={z + (h * i) / n}
          w={w}
          d={d}
          r={r}
          fill={side}
          stroke={i === 0 ? line : side}
        />
      ))}
      <TopRect x={x} y={y} z={z + h} w={w} d={d} r={r} fill={top} stroke={line} />
      <line x1={lx0} y1={ly0} x2={lx0} y2={ly1} stroke={line} strokeWidth={1} />
      <line x1={rx0} y1={ry0} x2={rx0} y2={ry1} stroke={line} strokeWidth={1} />
    </g>
  );
}

function Box({ x, y, z, w, d, h }: { x: number; y: number; z: number; w: number; d: number; h: number }) {
  const t = z + h;
  const common = { stroke: LINE, strokeWidth: 1, strokeLinejoin: "round" as const };
  return (
    <g>
      <polygon
        points={pts([
          [x, y + d, z],
          [x + w, y + d, z],
          [x + w, y + d, t],
          [x, y + d, t],
        ])}
        fill={SIDE}
        {...common}
      />
      <polygon
        points={pts([
          [x + w, y, z],
          [x + w, y + d, z],
          [x + w, y + d, t],
          [x + w, y, t],
        ])}
        fill="#212121"
        {...common}
      />
      <polygon
        points={pts([
          [x, y, t],
          [x + w, y, t],
          [x + w, y + d, t],
          [x, y + d, t],
        ])}
        fill={TOP}
        {...common}
      />
    </g>
  );
}

export type RangeKey = "7D" | "30D" | "90D";

export type RangeData = {
  total: number;
  delta: number;
  bars: number[];
};

const EMPTY_DATA: Record<RangeKey, RangeData> = {
  "7D": { total: 0, delta: 0, bars: [0, 0, 0, 0, 0, 0, 0] },
  "30D": { total: 0, delta: 0, bars: [0, 0, 0, 0, 0, 0, 0] },
  "90D": { total: 0, delta: 0, bars: [0, 0, 0, 0, 0, 0, 0] },
};

const RANGE_KEYS: RangeKey[] = ["7D", "30D", "90D"];
const DAYS: Record<RangeKey, number> = { "7D": 7, "30D": 30, "90D": 90 };
const MAX_LAYERS = 8;

function useCountUp(target: number, ms = 700) {
  const [value, setValue] = React.useState(target);
  const from = React.useRef(target);

  React.useEffect(() => {
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
      from.current = target;
      setValue(target);
      return;
    }
    const start = performance.now();
    const a = from.current;
    let raf = 0;
    const tick = (t: number) => {
      const p = Math.min(1, (t - start) / ms);
      const eased = 1 - Math.pow(1 - p, 3);
      const v = a + (target - a) * eased;
      from.current = v;
      setValue(v);
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, ms]);

  return Math.round(value);
}

export type MetricsBoardProps = {
  title?: string;
  label?: string;
  metric?: string;
  data?: Record<RangeKey, RangeData>;
  defaultRange?: RangeKey;
  className?: string;
};

export default function MetricsBoard({
  title = "PIXELGUARD",
  label = "SECURITY EVENT LOG",
  metric = "files scanned",
  data = EMPTY_DATA,
  defaultRange = "30D",
  className = "",
}: MetricsBoardProps) {
  const [range, setRange] = React.useState<RangeKey>(defaultRange);
  const current = data[range] ?? EMPTY_DATA[range];
  const total = useCountUp(current.total);
  const days = DAYS[range];

  const BASE_TOP = 0.5;
  const RAIL_TOP = BASE_TOP + 0.2;
  const PANEL = { x: 1, y: 0.2, z: 2.6, w: 8, d: 0.5, h: 3.6 };
  const FACE_Y = PANEL.y + PANEL.d;
  const PANEL_TOP = PANEL.z + PANEL.h;
  const faceT = frontPlane(PANEL.x, FACE_Y, PANEL_TOP);

  const mono = {
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace",
  } as const;

  return (
    <div
      className={`pixel-box relative w-full overflow-hidden bg-black p-5 text-white ${className}`}
      style={mono}
    >
      <div className="flex items-start justify-between text-[11px]">
        <span className="font-pixel text-[10px] text-white">{label}</span>
        <span className="tracking-[0.2em] text-neutral-500">{title}</span>
      </div>

      <svg
        viewBox="-225 -220 580 540"
        className="mx-auto -mt-1 block w-full max-w-[460px] select-none"
        role="img"
        aria-label={`${metric} board: ${total.toLocaleString("en-US")} in the last ${days} days`}
        style={{ overflow: "visible" }}
      >
        <Slab x={0} y={0} z={0} w={10} d={6.4} h={BASE_TOP} r={0.7} />
        <TopRect
          x={0.35}
          y={0.35}
          z={BASE_TOP}
          w={9.3}
          d={5.7}
          r={0.45}
          fill="none"
          stroke={LINE_SOFT}
        />
        {[
          [0.7, 5.7],
          [9.3, 0.7],
        ].map(([sx, sy], i) => (
          <g key={i} transform={topPlane(sx, sy, BASE_TOP)}>
            <circle r={0.09} fill="#3a3a3a" stroke={LINE_SOFT} vectorEffect="non-scaling-stroke" />
          </g>
        ))}

        <Box x={4.5} y={0.35} z={BASE_TOP} w={1} d={0.4} h={PANEL.z - BASE_TOP} />
        <Box {...PANEL} />

        <g transform={faceT}>
          <rect
            x={0.3}
            y={0.3}
            width={PANEL.w - 0.6}
            height={PANEL.h - 0.6}
            rx={0.15}
            fill="#0a0a0a"
            stroke={LINE_SOFT}
            strokeWidth={1}
            vectorEffect="non-scaling-stroke"
          />
          <text x={0.75} y={1.15} fontSize={0.34} fill="#d4d4d4" style={mono}>
            {metric} · last {days} days
          </text>
          <text x={0.7} y={2.28} fontSize={1.15} fontWeight={700} fill="#ffffff" style={mono}>
            {total.toLocaleString("en-US")}
          </text>
          <text x={0.75} y={2.78} fontSize={0.32} fill="#a3a3a3" style={mono}>
            total recorded scans
          </text>
          <line
            x1={0.75}
            y1={2.95}
            x2={7.25}
            y2={2.95}
            stroke={LINE_SOFT}
            strokeWidth={1}
            vectorEffect="non-scaling-stroke"
          />
        </g>
        <g transform={frontPlane(PANEL.x, FACE_Y, PANEL_TOP)}>
          <circle cx={7.75} cy={PANEL.h - 0.15} r={0.06} fill="#444" />
        </g>

        <Slab x={0.9} y={2.2} z={BASE_TOP} w={7.5} d={1.3} h={0.2} r={0.3} />

        {current.bars.map((value, i) => {
          const bx = 1.25 + i * 1.0;
          return (
            <g key={i}>
              {Array.from({ length: MAX_LAYERS }, (_, j) => {
                const visible = j < value;
                return (
                  <g
                    key={j}
                    style={{
                      opacity: visible ? 1 : 0,
                      transform: `translateY(${visible ? 0 : -10}px)`,
                      transition: `opacity 260ms ease ${j * 28}ms, transform 260ms ease ${j * 28}ms`,
                    }}
                  >
                    <Slab
                      x={bx}
                      y={2.45}
                      z={RAIL_TOP + j * 0.34}
                      w={0.8}
                      d={0.8}
                      h={0.22}
                      r={0.18}
                    />
                  </g>
                );
              })}
            </g>
          );
        })}

        <g transform={topPlane(0.8, 5.55, BASE_TOP)}>
          <text x={0} y={0} fontSize={0.4} fill="#d4d4d4" letterSpacing={0.05} style={mono}>
            RANGE
          </text>
        </g>

        <g role="radiogroup" aria-label="Range">
          {RANGE_KEYS.map((key, i) => {
            const active = key === range;
            const kx = 2.1 + i * 2.4;
            const ky = 4.05;
            const w = 2.0;
            const d = 1.4;
            const select = () => setRange(key);
            return (
              <g
                key={key}
                role="radio"
                aria-checked={active}
                aria-label={`${DAYS[key]} days`}
                tabIndex={0}
                onClick={select}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    select();
                  }
                }}
                style={{
                  cursor: "pointer",
                  outline: "none",
                  transform: `translateY(${active ? 3 : 0}px)`,
                  transition: "transform 160ms ease",
                }}
              >
                <Slab
                  x={kx}
                  y={ky}
                  z={BASE_TOP}
                  w={w}
                  d={d}
                  h={0.3}
                  r={0.35}
                  top={active ? "#2c2c2c" : TOP}
                />
                <g transform={topPlane(kx, ky, BASE_TOP + 0.3)}>
                  <text
                    x={0.32}
                    y={d / 2 + 0.19}
                    fontSize={0.5}
                    fontWeight={active ? 700 : 500}
                    fill={active ? "#ffffff" : "#d4d4d4"}
                    style={mono}
                  >
                    {key}
                  </text>
                  <circle
                    cx={w - 0.45}
                    cy={d / 2}
                    r={0.14}
                    fill={active ? "#ffffff" : "#1a1a1a"}
                    stroke={active ? "#ffffff" : LINE_SOFT}
                    vectorEffect="non-scaling-stroke"
                    style={{
                      filter: active ? "drop-shadow(0 0 3px rgba(255,255,255,.9))" : "none",
                      transition: "fill 160ms ease",
                    }}
                  />
                </g>
              </g>
            );
          })}
        </g>
      </svg>

      <div className="mt-1 flex items-end justify-between text-[11px]">
        <span className="tracking-[0.2em] text-neutral-400">PICK A RANGE</span>
        <span className="font-semibold text-white">
          {days}d · {metric}
        </span>
      </div>
    </div>
  );
}
