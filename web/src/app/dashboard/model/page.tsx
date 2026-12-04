"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "@/lib/api";
import type { ModelMetrics, ReplayBenchmark } from "@/lib/types";

export default function ModelMetricsPage() {
  const [metrics, setMetrics] = useState<ModelMetrics | null>(null);
  const [replay, setReplay] = useState<ReplayBenchmark | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getModelMetrics()
      .then(setMetrics)
      .catch(() => setError("Unable to load model metrics from API."));
    api
      .getBenchmarks()
      .then((b) => {
        if (b?.replay) setReplay(b.replay);
      })
      .catch(() => {});
  }, []);

  return (
    <div className="min-h-screen bg-bg text-text">
      <header className="border-b border-border bg-surface">
        <div className="max-w-[1200px] mx-auto px-6 h-16 flex items-center justify-between">
          <Link
            href="/dashboard"
            className="inline-flex items-center gap-2 font-mono text-xs text-text-secondary hover:text-text min-h-[44px]"
          >
            <ArrowLeft className="h-4 w-4" strokeWidth={1.6} />
            Back to Console
          </Link>
          <span className="font-mono text-xs uppercase tracking-[0.08em] text-accent">
            CIC-IDS2017 · MON-WED TRAIN / THU-FRI TEST
          </span>
        </div>
      </header>

      <main className="max-w-[1200px] mx-auto px-6 py-8 space-y-6">
        {error && (
          <div className="rounded-[8px] border border-accent/60 bg-panel p-4 font-mono text-xs text-accent">
            {error}
          </div>
        )}

        {!metrics && !error ? (
          <div className="rounded-[10px] border border-border bg-panel p-8 font-mono text-xs text-text-muted animate-pulse">
            Loading model evaluation metrics...
          </div>
        ) : metrics ? (
          <>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="rounded-[10px] border border-border bg-panel p-4">
                <div className="font-mono text-[11px] text-text-faint uppercase">
                  Accuracy
                </div>
                <div className="mt-2 font-mono text-2xl font-medium">
                  {(metrics.random_forest.accuracy * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-[10px] border border-border bg-panel p-4">
                <div className="font-mono text-[11px] text-text-faint uppercase">
                  Macro F1 (Thu–Fri)
                </div>
                <div className="mt-2 font-mono text-2xl font-medium text-accent">
                  {(metrics.random_forest.macro_f1 ?? metrics.random_forest.f1).toFixed(3)}
                </div>
              </div>
              <div className="rounded-[10px] border border-border bg-panel p-4">
                <div className="font-mono text-[11px] text-text-faint uppercase">
                  Benign FPR
                </div>
                <div className="mt-2 font-mono text-2xl font-medium">
                  {((metrics.random_forest.false_positive_rate ?? 0) * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-[10px] border border-border bg-panel p-4">
                <div className="font-mono text-[11px] text-text-faint uppercase">
                  Isolation Forest F1
                </div>
                <div className="mt-2 font-mono text-2xl font-medium">
                  {metrics.isolation_forest.f1.toFixed(3)}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="rounded-[10px] border border-border bg-panel p-5">
                <h2 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted mb-4">
                  Confusion Matrix ({metrics.test_samples.toLocaleString()} held-out flows)
                </h2>
                <div className="overflow-x-auto">
                  <table className="w-full font-mono text-xs text-center">
                    <thead>
                      <tr className="border-b border-border text-text-faint">
                        <th className="p-2 text-left font-normal">True \ Pred</th>
                        {metrics.classes.map((c) => (
                          <th key={c} className="p-2 font-normal">
                            {c}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {metrics.random_forest.confusion_matrix.map((row, i) => (
                        <tr key={metrics.classes[i]} className="border-b border-border">
                          <td className="p-2 text-left text-text-secondary">
                            {metrics.classes[i]}
                          </td>
                          {row.map((val, j) => (
                            <td
                              key={j}
                              className={`p-2 ${
                                i === j ? "text-text font-medium" : "text-accent"
                              }`}
                            >
                              {val.toLocaleString()}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="rounded-[10px] border border-border bg-panel p-5">
                <h2 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted mb-4">
                  Feature Importance
                </h2>
                <div className="h-72">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={metrics.feature_importance.slice(0, 8)}
                      layout="vertical"
                      margin={{ left: 30 }}
                    >
                      <XAxis type="number" stroke="#858379" fontSize={10} />
                      <YAxis
                        type="category"
                        dataKey="feature"
                        stroke="#B7B5AC"
                        fontSize={10}
                        width={110}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#121310",
                          border: "1px solid #36372E",
                          fontFamily: "var(--font-ibm-plex-mono)",
                          fontSize: "11px",
                        }}
                      />
                      <Bar dataKey="importance" fill="#FF6A2B" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>

            {replay?.attacks && (
              <div className="rounded-[10px] border border-border bg-panel p-5">
                <h2 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted mb-4">
                  PCAP Replay Detection & Block Latency
                </h2>
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono text-xs">
                    <thead>
                      <tr className="border-b border-border text-text-faint">
                        <th className="py-2 pr-4 font-normal">Attack</th>
                        <th className="py-2 pr-4 font-normal text-right">Packets</th>
                        <th className="py-2 pr-4 font-normal text-right">Detect (ms)</th>
                        <th className="py-2 font-normal text-right">Block (ms)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {replay.attacks.map((a) => (
                        <tr key={a.attack_type}>
                          <td className="py-2 pr-4 text-text">{a.attack_type}</td>
                          <td className="py-2 pr-4 text-right text-text-secondary">
                            {a.packets_replayed}
                          </td>
                          <td className="py-2 pr-4 text-right text-text">
                            {a.detection_latency_ms}
                          </td>
                          <td className="py-2 text-right text-accent">
                            {a.time_to_block_ms}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </>
        ) : null}
      </main>
    </div>
  );
}
