"use client";

import {
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { LiveStats } from "@/lib/types";

export interface PpsPoint {
  time: string;
  pps: number;
  halfOpen: number;
  blockedEvent?: boolean;
}

export default function LiveCharts({
  history,
  stats,
  loading = false,
}: {
  history: PpsPoint[];
  stats: LiveStats | null;
  loading?: boolean;
}) {
  if (loading) {
    return (
      <div className="rounded-[10px] border border-border bg-panel p-5 animate-pulse">
        <div className="h-3 w-48 bg-hover rounded mb-4" />
        <div className="h-52 bg-surface rounded-[8px]" />
      </div>
    );
  }

  const blockMarkers = history.filter((p) => p.blockedEvent).map((p) => p.time);

  return (
    <div className="rounded-[10px] border border-border bg-panel p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3 mb-4">
        <h3 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted">
          Traffic & Half-Open Connections
        </h3>
        <div className="flex items-center gap-4 font-mono text-xs">
          <span className="inline-flex items-center gap-1.5 text-text">
            <span className="h-0.5 w-3 bg-text" /> {stats?.pps ?? 0} pkt/s
          </span>
          <span className="inline-flex items-center gap-1.5 text-accent">
            <span className="h-0.5 w-3 bg-accent" /> {stats?.half_open_tcp ?? 0} SYN half-open
          </span>
        </div>
      </div>

      {history.length === 0 ? (
        <div className="h-56 flex items-center justify-center font-mono text-xs text-text-faint">
          Waiting for telemetry stream...
        </div>
      ) : (
        <div className="h-56">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={history}>
              <CartesianGrid stroke="#26271F" vertical={false} />
              <XAxis
                dataKey="time"
                stroke="#858379"
                fontSize={10}
                tickLine={false}
              />
              <YAxis stroke="#858379" fontSize={10} tickLine={false} />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#121310",
                  border: "1px solid #36372E",
                  borderRadius: "6px",
                  fontFamily: "var(--font-ibm-plex-mono)",
                  fontSize: "12px",
                  color: "#ECEAE3",
                }}
              />
              {blockMarkers.map((t) => (
                <ReferenceLine
                  key={t}
                  x={t}
                  stroke="#FF6A2B"
                  strokeDasharray="4 4"
                  label={{
                    value: "BLOCKED",
                    position: "top",
                    fill: "#FF6A2B",
                    fontSize: 9,
                  }}
                />
              ))}
              <Line
                type="monotone"
                dataKey="pps"
                name="packets/s"
                stroke="#ECEAE3"
                strokeWidth={1.8}
                dot={false}
                isAnimationActive={false}
              />
              <Line
                type="monotone"
                dataKey="halfOpen"
                name="SYN half-open"
                stroke="#FF6A2B"
                strokeWidth={1.8}
                dot={false}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}
