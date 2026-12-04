import type {
  AlertItem,
  BlockedIPItem,
  EngineConfig,
  LiveStats,
  ModelMetrics,
  ReplayBenchmark,
  TopologyData,
  TraceRow,
} from "./types";

export const API_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export const WS_URL =
  process.env.NEXT_PUBLIC_WS_URL || "ws://localhost:8000/ws/live";

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    throw new Error(`API ${path} failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getConfig: () => fetchJSON<EngineConfig>("/api/config"),
  getStats: () => fetchJSON<LiveStats>("/api/stats"),
  getTrace: (limit = 12) => fetchJSON<TraceRow[]>(`/api/trace?limit=${limit}`),
  getAlerts: (limit = 50) => fetchJSON<AlertItem[]>(`/api/alerts?limit=${limit}`),
  getTopology: () => fetchJSON<TopologyData>("/api/topology"),
  getBlocked: () => fetchJSON<BlockedIPItem[]>("/api/blocked"),
  getModelMetrics: () => fetchJSON<ModelMetrics>("/api/model/metrics"),
  getBenchmarks: () =>
    fetchJSON<{ xdp: Record<string, unknown>; replay: ReplayBenchmark }>(
      "/api/benchmarks"
    ),
  blockIP: (ip: string, reason = "Manual operator block", ttl_seconds = 300) =>
    fetchJSON<BlockedIPItem>("/api/block", {
      method: "POST",
      body: JSON.stringify({ ip, reason, ttl_seconds }),
    }),
  unblockIP: (ip: string) =>
    fetchJSON<{ ip: string; unblocked: boolean }>("/api/unblock", {
      method: "POST",
      body: JSON.stringify({ ip }),
    }),
  launchAttack: (attack_type: string, target_ip = "172.28.0.20", duration_sec = 3.0) =>
    fetchJSON<{ status: string; attack_type: string; target_ip: string }>(
      "/api/attacks/launch",
      {
        method: "POST",
        body: JSON.stringify({ attack_type, target_ip, duration_sec }),
      }
    ),
};
