"use client";

import { ShieldOff } from "lucide-react";
import type { BlockedIPItem } from "@/lib/types";

export default function BlockedTable({
  blocked,
  onUnblock,
  publicDemoMode = false,
  loading = false,
}: {
  blocked: BlockedIPItem[];
  onUnblock: (ip: string) => void;
  publicDemoMode?: boolean;
  loading?: boolean;
}) {
  return (
    <div className="rounded-[10px] border border-border bg-panel p-5">
      <div className="flex items-center justify-between border-b border-border pb-3 mb-4">
        <h3 className="font-mono text-xs uppercase tracking-[0.08em] text-text-muted">
          Blocked IPs
        </h3>
        <span className="font-mono text-xs text-text-secondary">
          {blocked.length} active
        </span>
      </div>

      {loading ? (
        <div className="space-y-2 animate-pulse">
          <div className="h-10 bg-surface rounded" />
          <div className="h-10 bg-surface rounded" />
        </div>
      ) : blocked.length === 0 ? (
        <p className="text-xs font-mono text-text-faint py-10 text-center">
          No active firewall blocks.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs min-w-[480px]">
            <thead>
              <tr className="border-b border-border text-text-faint">
                <th className="py-2 pr-3 font-normal">IP Address</th>
                <th className="py-2 pr-3 font-normal">Backend</th>
                <th className="py-2 pr-3 font-normal">Reason</th>
                <th className="py-2 font-normal text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {blocked.map((b) => (
                <tr key={b.ip}>
                  <td className="py-2.5 pr-3 text-accent font-medium whitespace-nowrap">
                    {b.ip}
                  </td>
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <span className="px-2 py-0.5 rounded-[4px] border border-border-strong bg-surface text-text-secondary">
                      {b.backend}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 text-text-muted max-w-xs truncate">
                    {b.reason}
                  </td>
                  <td className="py-2.5 text-right">
                    <button
                      type="button"
                      disabled={publicDemoMode}
                      onClick={() => onUnblock(b.ip)}
                      title={
                        publicDemoMode
                          ? "Available when running locally"
                          : `Unblock ${b.ip}`
                      }
                      className="inline-flex items-center gap-1.5 rounded-[6px] border border-border-strong bg-surface hover:bg-hover disabled:opacity-45 px-3 min-h-[36px] text-text transition-colors cursor-pointer disabled:cursor-not-allowed"
                    >
                      <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.6} />
                      {publicDemoMode ? "Local only" : "Unblock"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
