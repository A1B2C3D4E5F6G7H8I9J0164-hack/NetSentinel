"use client";

import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { api, WS_URL } from "@/lib/api";
import type { AlertItem, LivePayload, TraceRow } from "@/lib/types";
import { useReducedMotion } from "@/hooks/useMotionPrefs";

const FALLBACK_TRACE: TraceRow[] = [
  { time: "14:02:11.204", proto: "TCP", src: "10.0.4.21:51234", dst: "172.28.0.10:443", flags: "SYN" },
  { time: "14:02:11.205", proto: "TCP", src: "172.28.0.10:443", dst: "10.0.4.21:51234", flags: "SYN-ACK" },
  { time: "14:02:11.207", proto: "TCP", src: "10.0.4.21:51234", dst: "172.28.0.10:443", flags: "ACK" },
  { time: "14:02:11.311", proto: "DNS", src: "10.0.4.21:5353", dst: "10.0.0.1:53", flags: "A api.local" },
  { time: "14:02:12.018", proto: "TCP", src: "203.0.113.45:1024", dst: "172.28.0.10:80", flags: "SYN" },
  { time: "14:02:12.018", proto: "TCP", src: "203.0.113.45:1025", dst: "172.28.0.10:80", flags: "SYN" },
  { time: "14:02:12.019", proto: "TCP", src: "203.0.113.45:1026", dst: "172.28.0.10:80", flags: "SYN" },
];

export default function LiveTracePanel() {
  const reducedMotion = useReducedMotion();
  const [rows, setRows] = useState<TraceRow[]>(FALLBACK_TRACE);
  const [alert, setAlert] = useState<AlertItem | null>(null);
  const [isLive, setIsLive] = useState(false);
  const [iface, setIface] = useState("en0");
  const [backend, setBackend] = useState("pf anchor");

  useEffect(() => {
    api
      .getConfig()
      .then((cfg) => {
        setIface(cfg.interface);
        setBackend(cfg.firewall_backend);
      })
      .catch(() => {});

    api
      .getTrace(7)
      .then((t) => {
        if (t.length > 0) {
          setRows(t.slice(0, 7));
          setIsLive(true);
        }
      })
      .catch(() => {});

    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(WS_URL);
      ws.onmessage = (ev) => {
        const payload = JSON.parse(ev.data) as LivePayload;
        if (payload.trace && payload.trace.length > 0) {
          setRows(payload.trace.slice(0, 7));
          setIsLive(true);
        }
        if (payload.alerts && payload.alerts.length > 0) {
          setAlert(payload.alerts[0]);
        }
        if (payload.stats?.firewall_backend) {
          setBackend(payload.stats.firewall_backend);
        }
      };
    } catch {
      // Fallback stays active
    }

    return () => {
      if (ws) ws.close();
    };
  }, []);

  return (
    <div className="rounded-[10px] border border-border bg-panel p-4 sm:p-5">
      <div className="flex items-center justify-between border-b border-border pb-3 mb-3 font-mono text-xs text-text-muted">
        <div className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-full bg-accent" />
          <span>
            capture · {iface} · {isLive ? "live" : "standby"}
          </span>
        </div>
        <span className="text-text-faint">
          {isLive ? "live trace" : "illustrative trace"}
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left font-mono text-[11px] sm:text-xs">
          <thead>
            <tr className="text-text-faint border-b border-border">
              <th className="py-1.5 pr-3 font-normal">TIME</th>
              <th className="py-1.5 pr-3 font-normal">PROTO</th>
              <th className="py-1.5 pr-3 font-normal">SOURCE</th>
              <th className="py-1.5 pr-3 font-normal">DEST</th>
              <th className="py-1.5 font-normal">FLAGS</th>
            </tr>
          </thead>
          <tbody>
            <AnimatePresence initial={false}>
              {rows.map((r, idx) => (
                <motion.tr
                  key={`${r.time}-${r.src}-${idx}`}
                  initial={reducedMotion ? false : { opacity: 0, y: -4 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.2 }}
                  className="text-text-secondary"
                >
                  <td className="py-1 pr-3 text-text-faint whitespace-nowrap">
                    {r.time}
                  </td>
                  <td className="py-1 pr-3 text-text whitespace-nowrap">
                    {r.proto}
                  </td>
                  <td className="py-1 pr-3 whitespace-nowrap">{r.src}</td>
                  <td className="py-1 pr-3 whitespace-nowrap">{r.dst}</td>
                  <td
                    className={`py-1 whitespace-nowrap ${
                      r.flags === "SYN" ? "text-accent" : "text-text-secondary"
                    }`}
                  >
                    {r.flags}
                  </td>
                </motion.tr>
              ))}
            </AnimatePresence>
          </tbody>
        </table>
      </div>

      <div className="py-2 text-center font-mono text-[11px] text-text-faint">
        … half-open connections climbing
      </div>

      <div className="rounded-[8px] border border-accent/70 bg-surface p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] mb-1.5">
          <span className="text-accent uppercase">
            ALERT · {(alert?.attack_type || "SYN_FLOOD").toUpperCase()} · severity{" "}
            {alert?.severity || "high"}
          </span>
          <span className="text-text-muted">
            BLOCKED · {backend} · TTL 5m
          </span>
        </div>
        <p className="text-xs text-text-secondary leading-relaxed">
          {alert?.explanation ||
            "203.0.113.45 opened hundreds of connections to port 80 and never completed the handshake. The source was blocked at the firewall."}
        </p>
      </div>
    </div>
  );
}
