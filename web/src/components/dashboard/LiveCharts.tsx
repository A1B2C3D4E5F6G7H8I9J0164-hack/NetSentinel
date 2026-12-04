"use client";

import { motion } from "motion/react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { LiveStats } from "@/lib/types";
import { useReducedMotion } from "@/hooks/useMotionPrefs";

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
  const reducedMotion = useReducedMotion();
  const peakPps = Math.max(...history.map((point) => point.pps), stats?.pps ?? 0);
  const blockMarkers = history.filter((point) => point.blockedEvent);

  return (
    <motion.section
      initial={reducedMotion ? false : { opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, ease: "easeOut" }}
      className="overflow-hidden rounded-2xl border border-border bg-panel shadow-[0_18px_55px_rgba(0,0,0,0.18)]"
      aria-labelledby="traffic-chart-title"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border px-5 py-5 sm:px-6">
        <div>
          <div className="mb-2 flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.16em] text-text-faint">
            <span className="relative flex h-2 w-2">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-accent opacity-50 motion-reduce:animate-none" />
              <span className="relative inline-flex h-2 w-2 rounded-full bg-accent" />
            </span>
            Live telemetry
          </div>
          <h2 id="traffic-chart-title" className="text-lg font-semibold tracking-tight text-text">
            Traffic pulse
          </h2>
          <p className="mt-1 text-xs text-text-muted">
            Packet throughput and half-open connections · latest {history.length || 0} readings
          </p>
        </div>

        <div className="flex flex-wrap gap-2 font-mono text-[11px]">
          <div className="rounded-lg border border-border bg-surface px-3 py-2">
            <span className="text-text-faint">NOW </span>
            <span className="text-text">{(stats?.pps ?? 0).toLocaleString()} pkt/s</span>
          </div>
          <div className="rounded-lg border border-accent/25 bg-accent/[0.06] px-3 py-2">
            <span className="text-text-faint">PEAK </span>
            <span className="text-accent">{peakPps.toLocaleString()} pkt/s</span>
          </div>
        </div>
      </div>

      {loading ? (
        <div className="grid h-[280px] place-items-center px-5">
          <div className="w-full animate-pulse space-y-5">
            <div className="h-3 w-36 rounded bg-hover" />
            <div className="h-48 rounded-xl border border-border bg-surface" />
          </div>
        </div>
      ) : history.length === 0 ? (
        <div className="grid h-[280px] place-items-center px-5 text-center">
          <div>
            <div className="mx-auto mb-3 grid h-12 w-12 place-items-center rounded-2xl border border-border bg-surface text-accent">
              <span className="font-mono text-lg">⌁</span>
            </div>
            <p className="font-mono text-xs text-text-secondary">Waiting for telemetry stream</p>
            <p className="mt-1 text-xs text-text-faint">The chart will build as live readings arrive.</p>
          </div>
        </div>
      ) : (
        <div className="px-3 pb-4 pt-5 sm:px-5">
          <div className="h-[260px] sm:h-[300px]" role="img" aria-label="Live chart of packet rate and half-open TCP connections">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history} margin={{ top: 12, right: 8, left: -14, bottom: 0 }}>
                <defs>
                  <linearGradient id="ppsFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#ECEAE3" stopOpacity={0.2} />
                    <stop offset="95%" stopColor="#ECEAE3" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="synFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#FF6A2B" stopOpacity={0.24} />
                    <stop offset="95%" stopColor="#FF6A2B" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#26271F" strokeDasharray="3 7" vertical={false} />
                <XAxis
                  dataKey="time"
                  stroke="#858379"
                  fontSize={10}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={28}
                />
                <YAxis yAxisId="traffic" stroke="#858379" fontSize={10} tickLine={false} axisLine={false} width={48} />
                <YAxis yAxisId="syn" orientation="right" stroke="#FF6A2B" fontSize={10} tickLine={false} axisLine={false} width={38} />
                <Tooltip
                  cursor={{ stroke: "#55564B", strokeDasharray: "4 5" }}
                  contentStyle={{
                    backgroundColor: "#121310",
                    border: "1px solid #36372E",
                    borderRadius: "10px",
                    boxShadow: "0 12px 32px rgba(0,0,0,0.35)",
                    fontFamily: "var(--font-ibm-plex-mono)",
                    fontSize: "11px",
                    color: "#ECEAE3",
                  }}
                  labelStyle={{ color: "#9A988F", marginBottom: 4 }}
                  formatter={(value, name) => [
                    `${Number(value).toLocaleString()} ${name === "Packet rate" ? "pkt/s" : "flows"}`,
                    name,
                  ]}
                />
                {blockMarkers.map((point, index) => (
                  <ReferenceLine
                    key={`${point.time}-${index}`}
                    x={point.time}
                    yAxisId="traffic"
                    stroke="#FF6A2B"
                    strokeDasharray="4 4"
                    ifOverflow="hidden"
                  />
                ))}
                <Area
                  yAxisId="traffic"
                  type="monotone"
                  dataKey="pps"
                  name="Packet rate"
                  stroke="#ECEAE3"
                  strokeWidth={2}
                  fill="url(#ppsFill)"
                  activeDot={{ r: 4, fill: "#ECEAE3", stroke: "#0D0E0C", strokeWidth: 2 }}
                  isAnimationActive={false}
                />
                <Area
                  yAxisId="syn"
                  type="monotone"
                  dataKey="halfOpen"
                  name="Half-open"
                  stroke="#FF6A2B"
                  strokeWidth={2}
                  fill="url(#synFill)"
                  activeDot={{ r: 4, fill: "#FF6A2B", stroke: "#0D0E0C", strokeWidth: 2 }}
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t border-border pt-3">
            <div className="flex flex-wrap gap-x-5 gap-y-2 font-mono text-[10px] uppercase tracking-[0.1em] text-text-muted">
              <span className="inline-flex items-center gap-2"><span className="h-0.5 w-4 bg-text" /> Packet rate</span>
              <span className="inline-flex items-center gap-2"><span className="h-0.5 w-4 bg-accent" /> Half-open TCP</span>
              {blockMarkers.length > 0 && <span className="text-accent">│ Mitigation event</span>}
            </div>
            <span className="font-mono text-[10px] text-text-faint">
              {((stats?.bps ?? 0) / 1024).toFixed(1)} KB/s inbound
            </span>
          </div>
        </div>
      )}
    </motion.section>
  );
}
