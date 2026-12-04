"use client";

import { useState } from "react";
import { Play } from "lucide-react";

const ATTACKS = [
  { id: "syn_flood", label: "SYN Flood", desc: "Half-open TCP SYN burst" },
  { id: "port_scan", label: "Port Scan", desc: "Sequential SYN port probe" },
  { id: "icmp_flood", label: "ICMP Flood", desc: "Echo-request flood" },
  { id: "udp_flood", label: "UDP Flood", desc: "UDP/9000 datagram spray" },
  { id: "arp_spoofing", label: "ARP Spoofing", desc: "Conflicting MAC-to-IP reply" },
  { id: "dns_amplification", label: "DNS Amplification", desc: "Oversized ANY/TXT responses" },
];

export default function AttackLab({
  onLaunch,
  publicDemoMode = false,
}: {
  onLaunch: (attackType: string) => Promise<void>;
  publicDemoMode?: boolean;
}) {
  const [launching, setLaunching] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  async function trigger(id: string) {
    setLaunching(id);
    setStatusMsg(null);
    try {
      await onLaunch(id);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Action failed");
    } finally {
      setTimeout(() => setLaunching(null), 600);
    }
  }

  return (
    <div className="rounded-[10px] border border-border bg-panel p-5">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3 mb-4">
        <h3 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted">
          Attack Lab · 172.28.0.0/16
        </h3>
        <span className="font-mono text-[11px] text-text-faint">
          {publicDemoMode
            ? "Available when running locally"
            : "Target: 172.28.0.20"}
        </span>
      </div>

      {publicDemoMode && (
        <div className="mb-4 rounded-[6px] border border-border-strong bg-surface px-3.5 py-2.5 font-mono text-xs text-text-secondary">
          Attack execution and firewall mutations are disabled in the public
          replay demo. Available when running locally with{" "}
          <code className="text-text">docker compose up --build</code>.
        </div>
      )}

      {statusMsg && (
        <div className="mb-4 rounded-[6px] border border-accent/60 bg-surface px-3.5 py-2 font-mono text-xs text-accent">
          {statusMsg}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
        {ATTACKS.map((atk) => (
          <div
            key={atk.id}
            className="rounded-[8px] border border-border bg-surface p-3.5 flex items-center justify-between gap-3"
          >
            <div>
              <div className="font-mono text-xs font-medium text-text">
                {atk.label}
              </div>
              <div className="text-[11px] text-text-muted">{atk.desc}</div>
            </div>
            <button
              type="button"
              disabled={publicDemoMode || launching === atk.id}
              onClick={() => trigger(atk.id)}
              className="shrink-0 rounded-[6px] bg-accent disabled:opacity-40 text-bg font-medium px-3 min-h-[44px] font-mono text-xs inline-flex items-center gap-1.5 transition-opacity cursor-pointer disabled:cursor-not-allowed"
            >
              <Play className="h-3 w-3" strokeWidth={1.6} />
              {publicDemoMode
                ? "Local only"
                : launching === atk.id
                ? "Firing"
                : "Launch"}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
