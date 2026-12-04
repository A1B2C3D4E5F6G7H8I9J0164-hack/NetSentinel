"use client";

import { useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { AlertTriangle, ShieldBan, X } from "lucide-react";
import type { AlertItem } from "@/lib/types";
import { useReducedMotion } from "@/hooks/useMotionPrefs";

export default function AlertsFeed({
  alerts,
  onBlockIP,
  publicDemoMode = false,
  loading = false,
}: {
  alerts: AlertItem[];
  onBlockIP: (ip: string, reason: string) => void;
  publicDemoMode?: boolean;
  loading?: boolean;
}) {
  const reducedMotion = useReducedMotion();
  const [selected, setSelected] = useState<AlertItem | null>(null);
  const selectedContributions = Array.isArray(
    selected?.evidence.feature_contributions
  )
    ? (selected.evidence.feature_contributions as {
        feature: string;
        value: number;
        contribution: number;
      }[])
    : [];
  const maxContribution = Math.max(
    ...selectedContributions.map((item) => Math.abs(item.contribution)),
    0.0001
  );

  return (
    <div className="relative rounded-[10px] border border-border bg-panel p-5">
      <div className="flex items-center justify-between border-b border-border pb-3 mb-4">
        <h3 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted">
          Intrusion Alerts
        </h3>
        <span className="font-mono text-xs text-accent">
          {alerts.length} recent
        </span>
      </div>

      {loading ? (
        <div className="space-y-2 animate-pulse">
          <div className="h-16 bg-surface rounded-[8px]" />
          <div className="h-16 bg-surface rounded-[8px]" />
        </div>
      ) : alerts.length === 0 ? (
        <p className="text-xs font-mono text-text-faint py-10 text-center">
          No intrusion alerts yet.
        </p>
      ) : (
        <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
          <AnimatePresence initial={false}>
            {alerts.map((alert) => (
              <motion.button
                key={alert.id}
                type="button"
                onClick={() => setSelected(alert)}
                initial={reducedMotion ? false : { opacity: 0, y: -6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={reducedMotion ? undefined : { opacity: 0 }}
                transition={{ duration: 0.18 }}
                className="w-full text-left rounded-[8px] border border-border bg-surface hover:border-border-strong hover:bg-hover p-3.5 transition-colors cursor-pointer min-h-[44px]"
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <div className="flex items-center gap-2">
                    <AlertTriangle
                      className="h-3.5 w-3.5 text-accent"
                      strokeWidth={1.6}
                    />
                    <span className="font-mono text-xs font-medium uppercase text-text">
                      {alert.attack_type.replaceAll("_", " ")}
                    </span>
                    <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border border-accent/50 text-accent">
                      {alert.severity}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-text-faint">
                    {(alert.confidence * 100).toFixed(0)}% ·{" "}
                    {alert.detector.toUpperCase()}
                  </span>
                </div>
                <p className="font-mono text-xs text-text-secondary truncate">
                  {alert.source_ip} → {alert.target_ip}
                </p>
                <p className="text-xs text-text-muted mt-1 line-clamp-1">
                  {alert.explanation}
                </p>
              </motion.button>
            ))}
          </AnimatePresence>
        </div>
      )}

      {/* Details Drawer */}
      <AnimatePresence>
        {selected && (
          <motion.div
            initial={reducedMotion ? false : { opacity: 0, x: 24 }}
            animate={{ opacity: 1, x: 0 }}
            exit={reducedMotion ? undefined : { opacity: 0, x: 24 }}
            className="fixed inset-y-0 right-0 z-50 w-full max-w-md border-l border-border-strong bg-bg p-6 overflow-y-auto"
          >
            <div className="flex items-center justify-between border-b border-border pb-4 mb-6">
              <span className="font-mono text-xs uppercase tracking-[0.08em] text-accent">
                Alert Details
              </span>
              <button
                type="button"
                onClick={() => setSelected(null)}
                aria-label="Close alert drawer"
                className="p-2 rounded-[6px] border border-border-strong hover:bg-hover cursor-pointer min-h-[44px] min-w-[44px] flex items-center justify-center"
              >
                <X className="h-4 w-4" strokeWidth={1.6} />
              </button>
            </div>

            <h4 className="text-xl font-semibold uppercase tracking-tight mb-2">
              {selected.attack_type.replaceAll("_", " ")}
            </h4>
            <p className="font-mono text-xs text-text-muted mb-5">
              {selected.source_ip} → {selected.target_ip} ·{" "}
              {new Date(selected.timestamp * 1000).toLocaleTimeString()}
            </p>

            <div className="rounded-[8px] border border-border bg-panel p-4 mb-4">
              <div className="font-mono text-[11px] uppercase text-text-faint mb-1.5">
                Evidence Summary
              </div>
              <p className="text-sm text-text-secondary leading-relaxed">
                {selected.explanation}
              </p>
            </div>

            {selected.detector === "ml" && selectedContributions.length > 0 && (
              <div className="rounded-[8px] border border-border bg-panel p-4 mb-4">
                <div className="font-mono text-[11px] uppercase text-text-faint mb-1.5">
                  Random Forest · Decision Path
                </div>
                <p className="text-xs text-text-muted leading-relaxed mb-4">
                  Positive values raise the model’s attack score; negative values lower it.
                  These are path contributions, not SHAP values.
                </p>
                <div className="space-y-3">
                  {selectedContributions.map((item) => (
                    <div key={item.feature}>
                      <div className="flex items-center justify-between gap-3 font-mono text-[11px] mb-1">
                        <span className="text-text-secondary truncate">
                          {item.feature} · {item.value.toLocaleString(undefined, { maximumSignificantDigits: 4 })}
                        </span>
                        <span className={item.contribution >= 0 ? "text-accent" : "text-text-secondary"}>
                          {item.contribution >= 0 ? "+" : ""}{(item.contribution * 100).toFixed(1)} pp
                        </span>
                      </div>
                      <div className="h-1.5 rounded bg-surface overflow-hidden">
                        <div
                          className={`h-full rounded ${item.contribution >= 0 ? "bg-accent" : "bg-text-muted"}`}
                          style={{ width: `${(Math.abs(item.contribution) / maxContribution) * 100}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="rounded-[8px] border border-border bg-panel p-4 mb-6">
              <div className="font-mono text-[11px] uppercase text-text-faint mb-2">
                Raw Telemetry
              </div>
              <pre className="font-mono text-xs text-text-secondary overflow-x-auto">
                {JSON.stringify(selected.evidence, null, 2)}
              </pre>
            </div>

            <button
              type="button"
              disabled={publicDemoMode}
              onClick={() => {
                onBlockIP(
                  selected.source_ip,
                  `Blocked from alert: ${selected.attack_type}`
                );
                setSelected(null);
              }}
              className="w-full rounded-[6px] bg-accent disabled:opacity-45 text-bg font-medium min-h-[44px] text-sm flex items-center justify-center gap-2 transition-opacity cursor-pointer disabled:cursor-not-allowed"
            >
              <ShieldBan className="h-4 w-4" strokeWidth={1.6} />
              {publicDemoMode
                ? "Available when running locally"
                : `Block Source IP (${selected.source_ip})`}
            </button>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
