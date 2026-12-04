export interface LiveStats {
  timestamp: number;
  total_packets: number;
  total_bytes: number;
  pps: number;
  bps: number;
  active_flows: number;
  half_open_tcp: number;
  protocol_counts: Record<string, number>;
  top_talkers: { ip: string; bytes: number }[];
  blocked_count: number;
  alerts_count: number;
  firewall_backend: string;
  avg_detection_latency_ms: number;
}

export interface TopologyNode {
  id: string;
  label: string;
  role: "victim" | "sentinel" | "attacker" | "client";
  blocked: boolean;
  attacking: boolean;
}

export interface TopologyEdge {
  source: string;
  target: string;
  protocol: string;
  packets: number;
  malicious: boolean;
}

export interface TopologyData {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

export interface AlertItem {
  id: string;
  timestamp: number;
  attack_type: string;
  source_ip: string;
  target_ip: string;
  severity: "low" | "medium" | "high" | "critical";
  confidence: number;
  explanation: string;
  detector: "rule" | "ml";
  evidence: Record<string, unknown>;
}

export interface BlockedIPItem {
  ip: string;
  reason: string;
  blocked_at: number;
  expires_at: number | null;
  manual: boolean;
  attack_type: string | null;
  backend: string;
}

export interface ModelMetrics {
  dataset: string;
  split_strategy?: string;
  train_samples: number;
  test_samples: number;
  classes: string[];
  random_forest: {
    accuracy: number;
    macro_f1?: number;
    false_positive_rate?: number;
    per_class?: Record<
      string,
      { precision: number; recall: number; f1: number; support: number }
    >;
    precision: number;
    recall: number;
    f1: number;
    confusion_matrix: number[][];
  };
  isolation_forest: {
    precision: number;
    recall: number;
    f1: number;
    false_positive_rate?: number;
  };
  feature_importance: { feature: string; importance: number }[];
  trained_at: number;
}

export interface TraceRow {
  time: string;
  proto: string;
  src: string;
  dst: string;
  flags: string;
}

export interface BlockEvent {
  timestamp: number;
  ip: string;
}

export interface EngineConfig {
  public_demo_mode: boolean;
  replay_mode: boolean;
  interface: string;
  firewall_backend: string;
}

export interface ReplayBenchmark {
  mode: string;
  attacks: {
    attack_type: string;
    packets_replayed: number;
    detection_latency_ms: number | null;
    time_to_block_ms: number | null;
  }[];
}

export interface LivePayload {
  stats: LiveStats;
  topology: TopologyData;
  alerts: AlertItem[];
  blocked: BlockedIPItem[];
  trace?: TraceRow[];
  block_events?: BlockEvent[];
}
