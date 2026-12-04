"use client";

import type { TopologyData } from "@/lib/types";

export default function Topology2D({
  data,
  loading = false,
}: {
  data: TopologyData;
  loading?: boolean;
}) {
  if (loading) {
    return (
      <div className="h-[340px] rounded-[10px] border border-border bg-panel p-5 animate-pulse">
        <h3 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted mb-4">
          2D Network Topology
        </h3>
        <div className="h-64 bg-surface rounded-[8px]" />
      </div>
    );
  }

  const width = 760;
  const height = 300;
  const cx = width / 2;
  const cy = height / 2;

  const others = data.nodes.filter(
    (n) => n.role !== "victim" && n.role !== "sentinel"
  );

  const posMap = new Map<string, { x: number; y: number }>();
  for (const node of data.nodes) {
    if (node.role === "victim") {
      posMap.set(node.id, { x: cx, y: cy });
    } else if (node.role === "sentinel") {
      posMap.set(node.id, { x: cx - 125, y: cy });
    } else {
      const idx = others.findIndex((o) => o.id === node.id);
      const angle = (idx / Math.max(1, others.length)) * Math.PI * 2 - Math.PI / 4;
      const rx = 255;
      const ry = 105;
      posMap.set(node.id, {
        x: cx + Math.cos(angle) * rx,
        y: cy + Math.sin(angle) * ry,
      });
    }
  }

  return (
    <div className="rounded-[10px] border border-border bg-panel p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3 mb-4">
        <h3 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted">
          2D Network Topology
        </h3>
        <div className="flex items-center gap-4 font-mono text-[11px] text-text-faint">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-text" /> Victim / Client
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 bg-accent" /> Attacker
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-dashed border-accent" />{" "}
            Blocked
          </span>
        </div>
      </div>

      {data.nodes.length === 0 ? (
        <div className="h-[260px] flex items-center justify-center font-mono text-xs text-text-faint">
          Waiting for active network flows...
        </div>
      ) : (
        <div className="overflow-x-auto">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="w-full min-w-[520px] h-[280px]"
            role="img"
            aria-label="Network topology map"
          >
            {/* Edges */}
            {data.edges.slice(0, 40).map((edge, i) => {
              const s = posMap.get(edge.source);
              const d = posMap.get(edge.target);
              if (!s || !d) return null;
              return (
                <line
                  key={`${edge.source}-${edge.target}-${i}`}
                  x1={s.x}
                  y1={s.y}
                  x2={d.x}
                  y2={d.y}
                  stroke={edge.malicious ? "#FF6A2B" : "#36372E"}
                  strokeWidth={edge.malicious ? 1.5 : 1}
                  strokeDasharray={edge.malicious ? "4 3" : undefined}
                  opacity={edge.malicious ? 0.9 : 0.65}
                />
              );
            })}

            {/* Nodes */}
            {data.nodes.map((node) => {
              const p = posMap.get(node.id);
              if (!p) return null;
              const isAttacker = node.attacking || node.role === "attacker";
              const isVictim = node.role === "victim";
              const isSentinel = node.role === "sentinel";

              return (
                <g key={node.id} transform={`translate(${p.x}, ${p.y})`}>
                  {node.blocked && (
                    <circle
                      r={18}
                      fill="none"
                      stroke="#FF6A2B"
                      strokeWidth={1.5}
                      strokeDasharray="3 3"
                    />
                  )}
                  {isAttacker ? (
                    <rect
                      x={-8}
                      y={-8}
                      width={16}
                      height={16}
                      rx={2}
                      fill="#FF6A2B"
                    />
                  ) : isSentinel ? (
                    <polygon
                      points="0,-11 11,0 0,11 -11,0"
                      fill="#121310"
                      stroke="#ECEAE3"
                      strokeWidth={1.6}
                    />
                  ) : (
                    <circle
                      r={isVictim ? 11 : 6.5}
                      fill={isVictim ? "#ECEAE3" : "#1A1B17"}
                      stroke={isVictim ? "#ECEAE3" : "#9A988F"}
                      strokeWidth={1.5}
                    />
                  )}
                  <text
                    y={24}
                    textAnchor="middle"
                    fill="#B7B5AC"
                    fontSize="10"
                    fontFamily="var(--font-ibm-plex-mono)"
                  >
                    {node.label}
                    {node.blocked ? " [BLK]" : ""}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      )}
    </div>
  );
}
