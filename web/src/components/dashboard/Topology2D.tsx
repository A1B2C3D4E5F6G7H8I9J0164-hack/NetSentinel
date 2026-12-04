"use client";

import type { TopologyData } from "@/lib/types";
import { motion } from "motion/react";
import { useReducedMotion } from "@/hooks/useMotionPrefs";

export default function Topology2D({
  data,
  loading = false,
}: {
  data: TopologyData;
  loading?: boolean;
}) {
  const reducedMotion = useReducedMotion();
  if (loading) {
    return (
      <div className="rounded-[10px] border border-border bg-panel p-5">
        <h3 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted mb-4">
          2D Network Topology
        </h3>
        <div className="h-[280px] bg-surface rounded-[8px] animate-pulse" />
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
    <motion.section
      initial={reducedMotion ? false : { opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, ease: "easeOut" }}
      className="rounded-2xl border border-border bg-panel p-5 shadow-[0_18px_55px_rgba(0,0,0,0.18)]"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3 mb-4">
        <div>
          <div className="mb-1 font-mono text-[10px] uppercase tracking-[0.15em] text-text-faint">Live attack surface</div>
          <h3 className="font-semibold tracking-tight text-text">Network topology</h3>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-[0.06em] text-text-faint">
          <span className="rounded-md border border-border bg-surface px-2.5 py-1.5">{data.nodes.length} hosts</span>
          <span className="rounded-md border border-accent/25 bg-accent/[0.06] px-2.5 py-1.5 text-accent">{data.nodes.filter((node) => node.attacking || node.role === "attacker").length} threats</span>
          <span className="rounded-md border border-border bg-surface px-2.5 py-1.5">{data.nodes.filter((node) => node.blocked).length} contained</span>
        </div>
        <div className="hidden items-center gap-4 font-mono text-[11px] text-text-faint xl:flex">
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
        <div className="overflow-x-auto rounded-lg bg-[radial-gradient(ellipse_at_center,rgba(255,106,43,0.055),transparent_55%),#0d0e0c]">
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
                <motion.line
                  key={`${edge.source}-${edge.target}-${i}`}
                  x1={s.x}
                  y1={s.y}
                  x2={d.x}
                  y2={d.y}
                  stroke={edge.malicious ? "#FF6A2B" : "#55564B"}
                  strokeWidth={edge.malicious ? 1.5 : 1}
                  strokeDasharray={edge.malicious ? "5 5" : "2 7"}
                  initial={false}
                  animate={reducedMotion ? undefined : { strokeDashoffset: [0, edge.malicious ? -20 : -18], opacity: edge.malicious ? [0.55, 1, 0.55] : [0.35, 0.7, 0.35] }}
                  transition={reducedMotion ? undefined : { duration: edge.malicious ? 1.2 : 3.5, repeat: Infinity, ease: "linear" }}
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
                  {isVictim && <circle r="28" fill="#ECEAE3" opacity="0.035" />}
                  {isAttacker && !reducedMotion && (
                    <motion.circle
                      r="13"
                      fill="none"
                      stroke="#FF6A2B"
                      strokeWidth="1"
                      animate={{ r: [13, 22], opacity: [0.65, 0] }}
                      transition={{ duration: 1.8, repeat: Infinity, ease: "easeOut" }}
                    />
                  )}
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
    </motion.section>
  );
}
