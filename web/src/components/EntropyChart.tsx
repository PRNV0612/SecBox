import { useMemo, useRef, useState } from "react";
import { ENTROPY_PACKED, formatBytes } from "../format";

const W = 800;
const H = 180;
const PAD = { top: 10, right: 12, bottom: 24, left: 30 };

/** Entropy across the file: flat plateaus near 8 are packed or encrypted data. */
export function EntropyChart(props: { values: number[]; chunkSize: number; fileSize: number }) {
  const { values, chunkSize, fileSize } = props;
  const [hover, setHover] = useState<number | null>(null);
  const svgRef = useRef<SVGSVGElement>(null);

  const iw = W - PAD.left - PAD.right;
  const ih = H - PAD.top - PAD.bottom;
  const x = (i: number) => PAD.left + (values.length <= 1 ? 0 : (i / (values.length - 1)) * iw);
  const y = (v: number) => PAD.top + ih - (v / 8) * ih;

  const { line, area } = useMemo(() => {
    if (!values.length) return { line: "", area: "" };
    const pts = values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`);
    const l = `M${pts.join("L")}`;
    return { line: l, area: `${l}L${x(values.length - 1).toFixed(1)},${y(0)}L${x(0)},${y(0)}Z` };
  }, [values]);

  if (!values.length) return null;

  function onMove(e: React.MouseEvent<SVGSVGElement>) {
    const svg = svgRef.current;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    const px = ((e.clientX - rect.left) / rect.width) * W;
    const i = Math.round(((px - PAD.left) / iw) * (values.length - 1));
    setHover(i >= 0 && i < values.length ? i : null);
  }

  const packedShare = values.filter((v) => v >= ENTROPY_PACKED).length / values.length;
  const hv = hover !== null ? values[hover] : null;

  return (
    <figure className="entropy">
      <figcaption>
        <span>
          Entropy across the file{" "}
          <span className="muted">
            ({values.length} chunks of {formatBytes(chunkSize)})
          </span>
        </span>
        <span className="muted">
          {hv !== null && hover !== null
            ? `offset ${formatBytes(hover * chunkSize)}: ${hv.toFixed(2)} / 8`
            : `${Math.round(packedShare * 100)}% of the file is above ${ENTROPY_PACKED}`}
        </span>
      </figcaption>
      <svg
        ref={svgRef}
        viewBox={`0 0 ${W} ${H}`}
        className="entropy-svg"
        role="img"
        aria-label={`Entropy chart; ${Math.round(packedShare * 100)} percent of the file looks packed or encrypted`}
        onMouseMove={onMove}
        onMouseLeave={() => setHover(null)}
      >
        {[0, 2, 4, 6, 8].map((t) => (
          <g key={t}>
            <line x1={PAD.left} x2={W - PAD.right} y1={y(t)} y2={y(t)} className="grid" />
            <text x={PAD.left - 6} y={y(t) + 4} className="tick" textAnchor="end">
              {t}
            </text>
          </g>
        ))}
        <line x1={PAD.left} x2={W - PAD.right} y1={y(ENTROPY_PACKED)} y2={y(ENTROPY_PACKED)} className="packed-line" />
        <text x={W - PAD.right} y={y(ENTROPY_PACKED) - 4} className="tick packed-label" textAnchor="end">
          packed / encrypted ≥ {ENTROPY_PACKED}
        </text>
        <path d={area} className="area" />
        <path d={line} className="line" />
        <text x={PAD.left} y={H - 6} className="tick">
          0
        </text>
        <text x={W - PAD.right} y={H - 6} className="tick" textAnchor="end">
          {formatBytes(fileSize)}
        </text>
        {hover !== null && hv !== null && (
          <g>
            <line x1={x(hover)} x2={x(hover)} y1={PAD.top} y2={PAD.top + ih} className="hover-line" />
            <circle cx={x(hover)} cy={y(hv)} r={4} className="hover-dot" />
          </g>
        )}
      </svg>
    </figure>
  );
}
