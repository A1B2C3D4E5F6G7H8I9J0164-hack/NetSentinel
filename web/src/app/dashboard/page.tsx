"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { motion } from "motion/react";
import { useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Flame,
  LogOut,
  Network,
  Shield,
  ShieldBan,
} from "lucide-react";
import { api, WS_URL } from "@/lib/api";
import { createSupabaseBrowser } from "@/lib/supabase";
import type {
  AlertItem,
  BlockedIPItem,
  EngineConfig,
  LivePayload,
  LiveStats,
  TopologyData,
} from "@/lib/types";
import Topology2D from "@/components/dashboard/Topology2D";
import LiveCharts, { type PpsPoint } from "@/components/dashboard/LiveCharts";
import AlertsFeed from "@/components/dashboard/AlertsFeed";
import BlockedTable from "@/components/dashboard/BlockedTable";
import AttackLab from "@/components/dashboard/AttackLab";
import { useReducedMotion } from "@/hooks/useMotionPrefs";

type TabId = "overview" | "alerts" | "topology" | "blocked" | "attack-lab";

function Sparkline({ values, color }: { values: number[]; color: string }) {
  const points = values.slice(-18);
  if (points.length < 2) {
    return <div className="h-full border-b border-dashed border-border-strong" />;
  }
  const max = Math.max(...points, 1);
  const min = Math.min(...points, 0);
  const range = max - min || 1;
  const coords = points
    .map((value, index) => {
      const x = (index / (points.length - 1)) * 100;
      const y = 28 - ((value - min) / range) * 23;
      return `${x},${y}`;
    })
    .join(" ");
  return (
    <svg viewBox="0 0 100 32" preserveAspectRatio="none" className="h-full w-full overflow-visible" aria-hidden="true">
      <polyline points={coords} fill="none" stroke={color} strokeWidth="1.6" vectorEffect="non-scaling-stroke" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function DashboardPage() {
  const router = useRouter();
  const reducedMotion = useReducedMotion();
  const [authorized, setAuthorized] = useState(false);
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [config, setConfig] = useState<EngineConfig | null>(null);
  const [stats, setStats] = useState<LiveStats | null>(null);
  const [history, setHistory] = useState<PpsPoint[]>([]);
  const [topology, setTopology] = useState<TopologyData>({ nodes: [], edges: [] });
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [blocked, setBlocked] = useState<BlockedIPItem[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    async function checkAuth() {
      const supabase = createSupabaseBrowser();
      if (!supabase) {
        if (localStorage.getItem("netsentinel_demo_auth") === "1") {
          setAuthorized(true);
        } else {
          router.replace("/login");
        }
        return;
      }
      const { data } = await supabase.auth.getSession();
      if (!data.session) {
        router.replace("/login");
      } else {
        setAuthorized(true);
      }
    }
    checkAuth();
  }, [router]);

  useEffect(() => {
    if (!authorized) return;

    api.getConfig().then(setConfig).catch(() => {});

    let ws: WebSocket | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let prevBlockedCount = 0;

    function connect() {
      ws = new WebSocket(WS_URL);
      ws.onopen = () => {
        setWsConnected(true);
        setErrorMsg(null);
      };
      ws.onerror = () => {
        setErrorMsg("Unable to reach NetSentinel API WebSocket.");
        setLoading(false);
      };
      ws.onclose = () => {
        setWsConnected(false);
        setLoading(false);
        retryTimer = setTimeout(connect, 2000);
      };
      ws.onmessage = (ev) => {
        const data = JSON.parse(ev.data) as LivePayload;
        setStats(data.stats);
        setTopology(data.topology);
        setAlerts(data.alerts);
        setBlocked(data.blocked);
        setLoading(false);

        const nowLabel = new Date().toLocaleTimeString([], {
          hour12: false,
          minute: "2-digit",
          second: "2-digit",
        });
        const newBlock = data.stats.blocked_count > prevBlockedCount;
        prevBlockedCount = data.stats.blocked_count;

        setHistory((prev) => [
          ...prev.slice(-29),
          {
            time: nowLabel,
            pps: data.stats.pps,
            halfOpen: data.stats.half_open_tcp,
            blockedEvent: newBlock,
          },
        ]);
      };
    }

    connect();

    const supabase = createSupabaseBrowser();
    const channel = supabase
      ? supabase
          .channel("netsentinel-realtime")
          .on(
            "postgres_changes",
            { event: "INSERT", schema: "public", table: "alerts" },
            () => {
              api.getAlerts().then(setAlerts).catch(() => {});
            }
          )
          .on(
            "postgres_changes",
            { event: "*", schema: "public", table: "blocked_ips" },
            () => {
              api.getBlocked().then(setBlocked).catch(() => {});
            }
          )
          .subscribe()
      : null;

    return () => {
      if (retryTimer) clearTimeout(retryTimer);
      if (ws) ws.close();
      if (channel && supabase) supabase.removeChannel(channel);
    };
  }, [authorized]);

  async function handleSignOut() {
    const supabase = createSupabaseBrowser();
    if (supabase) await supabase.auth.signOut();
    localStorage.removeItem("netsentinel_demo_auth");
    router.push("/login");
  }

  async function handleBlockIP(ip: string, reason: string) {
    await api.blockIP(ip, reason);
    setBlocked(await api.getBlocked());
  }

  async function handleUnblockIP(ip: string) {
    await api.unblockIP(ip);
    setBlocked(await api.getBlocked());
  }

  async function handleLaunchAttack(attackType: string) {
    await api.launchAttack(attackType);
  }

  if (!authorized) {
    return (
      <div className="min-h-screen bg-bg flex items-center justify-center font-mono text-xs text-text-muted">
        Verifying operator session...
      </div>
    );
  }

  const publicDemo = config?.public_demo_mode ?? false;

  const pageTitles: Record<TabId, { title: string; subtitle: string }> = {
    overview: { title: "Security overview", subtitle: "Live network activity, detections, and response status." },
    alerts: { title: "Threat alerts", subtitle: "Review detections and inspect the evidence behind each one." },
    topology: { title: "Network topology", subtitle: "See active hosts, suspicious peers, and protected assets." },
    blocked: { title: "Mitigation center", subtitle: "Manage active source blocks and firewall response." },
    "attack-lab": { title: "Attack lab", subtitle: "Run controlled simulations against the isolated demo network." },
  };
  const kpis = [
    { label: "Packet throughput", value: (stats?.pps ?? 0).toLocaleString(), suffix: "pkt/s", note: `${(stats?.total_packets ?? 0).toLocaleString()} packets inspected`, icon: Activity, color: "#ECEAE3", accent: "text-text", values: history.map((point) => point.pps) },
    { label: "Active flows", value: (stats?.active_flows ?? 0).toLocaleString(), suffix: "flows", note: `${(stats?.half_open_tcp ?? 0).toLocaleString()} half-open TCP`, icon: Network, color: "#7DD3FC", accent: "text-sky-300", values: history.map((point) => point.halfOpen) },
    { label: "Threat detections", value: (stats?.alerts_count ?? alerts.length).toLocaleString(), suffix: "alerts", note: `${alerts.filter((alert) => alert.severity === "critical" || alert.severity === "high").length} high severity recent`, icon: AlertTriangle, color: "#FF6A2B", accent: "text-accent", values: history.map((point) => point.blockedEvent ? 1 : 0) },
    { label: "Blocked sources", value: (stats?.blocked_count ?? blocked.length).toLocaleString(), suffix: "active", note: stats?.firewall_backend ?? config?.firewall_backend ?? "Firewall ready", icon: ShieldBan, color: "#6EE7B7", accent: "text-emerald-300", values: history.map((point) => point.blockedEvent ? 1 : 0) },
  ];

  const navItems: { id: TabId; label: string; icon: typeof Activity }[] = [
    { id: "overview", label: "Overview", icon: Activity },
    { id: "alerts", label: "Alerts", icon: AlertTriangle },
    { id: "topology", label: "Topology", icon: Network },
    { id: "blocked", label: "Blocked IPs", icon: ShieldBan },
    { id: "attack-lab", label: "Attack lab", icon: Flame },
  ];

  return (
    <div className="min-h-screen bg-bg text-text flex flex-col md:flex-row">
      {/* Sidebar (stacks on top on mobile) */}
      <aside className="w-full md:w-64 shrink-0 border-b md:border-b-0 md:border-r border-border bg-surface flex flex-col justify-between">
        <div>
          <div className="h-16 px-5 border-b border-border flex items-center justify-between">
            <Link href="/" className="flex items-center gap-2.5">
              <Shield className="h-5 w-5 text-accent" strokeWidth={1.6} />
              <span className="font-semibold tracking-tight">NetSentinel</span>
            </Link>
            <button
              type="button"
              onClick={handleSignOut}
              aria-label="Sign out"
              className="md:hidden p-2 rounded-[6px] border border-border-strong min-h-[44px] min-w-[44px] flex items-center justify-center"
            >
              <LogOut className="h-4 w-4" strokeWidth={1.6} />
            </button>
          </div>

          <nav
            aria-label="Console navigation"
            className="grid grid-cols-2 gap-1 overflow-visible p-3 sm:grid-cols-3 md:flex md:flex-col"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  aria-current={active ? "page" : undefined}
                  className={`w-full shrink-0 flex items-center gap-2.5 px-3 min-h-[44px] rounded-lg text-sm font-medium transition-all cursor-pointer ${
                    active
                      ? "bg-accent/[0.08] border border-accent/25 text-text shadow-[inset_2px_0_0_#ff6a2b]"
                      : "text-text-muted hover:bg-hover hover:text-text"
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 ${active ? "text-accent" : ""}`}
                    strokeWidth={1.6}
                  />
                  {item.label}
                </button>
              );
            })}
            <Link
              href="/dashboard/model"
              className="w-full shrink-0 flex items-center gap-2.5 px-3 min-h-[44px] rounded-[6px] text-sm font-medium text-text-muted hover:bg-hover hover:text-text transition-colors"
            >
              <BarChart3 className="h-4 w-4" strokeWidth={1.6} />
              Model metrics
            </Link>
          </nav>
        </div>

        {/* Engine / Firewall / Interface status */}
        <div className="hidden md:block p-4 border-t border-border space-y-3">
          <div className="space-y-1.5 font-mono text-xs">
            <div className="flex items-center justify-between">
              <span className="text-text-faint">Engine</span>
              <span className={wsConnected ? "text-text" : "text-accent"}>
                {wsConnected ? "connected" : "offline"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-text-faint">Firewall</span>
              <span className="text-text-secondary">
                {stats?.firewall_backend ?? config?.firewall_backend ?? "auto"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-text-faint">Interface</span>
              <span className="text-text-secondary">
                {config?.interface ?? "eth0"}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleSignOut}
            className="w-full flex items-center justify-center gap-2 rounded-[6px] border border-border-strong bg-panel hover:bg-hover min-h-[44px] font-mono text-xs text-text-secondary transition-colors cursor-pointer"
          >
            <LogOut className="h-3.5 w-3.5" strokeWidth={1.6} />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 w-full max-w-[1680px] mx-auto p-4 sm:p-6 xl:p-8 space-y-6">
        {errorMsg && (
          <div className="rounded-[8px] border border-accent/60 bg-panel px-4 py-3 font-mono text-xs text-accent">
            {errorMsg}
          </div>
        )}

        <header className="flex flex-col justify-between gap-5 rounded-2xl border border-border bg-[radial-gradient(ellipse_at_top_right,rgba(255,106,43,0.09),transparent_42%),linear-gradient(135deg,#121310,#0f100e)] p-5 sm:flex-row sm:items-end sm:p-7">
          <div>
            <div className="mb-3 font-mono text-[10px] uppercase tracking-[0.18em] text-accent">
              NetSentinel <span className="text-text-faint">/ Security operations</span>
            </div>
            <h1 className="text-2xl font-semibold tracking-[-0.04em] sm:text-3xl">
              {pageTitles[activeTab].title}
            </h1>
            <p className="mt-2 max-w-xl text-sm text-text-muted">{pageTitles[activeTab].subtitle}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-[0.08em]">
            <div className="inline-flex min-h-9 items-center gap-2 rounded-lg border border-border-strong bg-bg/70 px-3">
              <span className={`relative flex h-2 w-2 ${wsConnected ? "text-emerald-300" : "text-accent"}`}>
                {wsConnected && !reducedMotion && <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-current opacity-50" />}
                <span className="relative inline-flex h-2 w-2 rounded-full bg-current" />
              </span>
              <span className={wsConnected ? "text-emerald-200" : "text-text-muted"}>{wsConnected ? "Live stream" : "Reconnecting"}</span>
            </div>
            <div className="min-h-9 rounded-lg border border-border bg-bg/50 px-3 py-2 text-text-faint">
              {publicDemo ? "Replay environment" : config?.interface ?? "Engine starting"}
            </div>
          </div>
        </header>

        {activeTab === "overview" && (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {kpis.map((item, index) => {
              const Icon = item.icon;
              return (
                <motion.article
                  key={item.label}
                  initial={reducedMotion ? false : { opacity: 0, y: 14 }}
                  animate={{ opacity: 1, y: 0 }}
                  whileHover={reducedMotion ? undefined : { y: -3, borderColor: "rgba(255,106,43,0.35)" }}
                  transition={{ duration: 0.35, delay: reducedMotion ? 0 : index * 0.07, ease: "easeOut" }}
                  className="group relative overflow-hidden rounded-xl border border-border bg-panel p-4 shadow-[0_12px_35px_rgba(0,0,0,0.12)] sm:p-5"
                >
                  <div className="pointer-events-none absolute -right-8 -top-10 h-28 w-28 rounded-full bg-accent/[0.035] blur-2xl transition-colors group-hover:bg-accent/[0.1]" />
                  <div className="relative flex items-start justify-between gap-3">
                    <div>
                      <p className="font-mono text-[10px] uppercase tracking-[0.13em] text-text-faint">{item.label}</p>
                      <div className="mt-3 flex items-baseline gap-2">
                        <span className={`font-mono text-3xl font-medium tracking-tight ${item.accent}`}>{item.value}</span>
                        <span className="font-mono text-[10px] text-text-faint">{item.suffix}</span>
                      </div>
                      <p className="mt-2 text-[11px] text-text-muted">{item.note}</p>
                    </div>
                    <span className={`grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-border bg-surface ${item.accent}`}>
                      <Icon className="h-4 w-4" strokeWidth={1.7} />
                    </span>
                  </div>
                  <div className="mt-4 h-8 opacity-70 transition-opacity group-hover:opacity-100">
                    <Sparkline values={item.values} color={item.color} />
                  </div>
                </motion.article>
              );
            })}
          </div>
        )}

        {(activeTab === "overview" || activeTab === "topology") && (
          <Topology2D data={topology} loading={loading} />
        )}

        {activeTab === "overview" && (
          <LiveCharts history={history} stats={stats} loading={loading} />
        )}

        {(activeTab === "overview" || activeTab === "attack-lab") && (
          <AttackLab
            onLaunch={handleLaunchAttack}
            publicDemoMode={publicDemo}
          />
        )}

        {(activeTab === "overview" || activeTab === "alerts" || activeTab === "blocked") && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {(activeTab === "overview" || activeTab === "alerts") && (
              <AlertsFeed
                alerts={alerts}
                onBlockIP={handleBlockIP}
                publicDemoMode={publicDemo}
                loading={loading}
              />
            )}
            {(activeTab === "overview" || activeTab === "blocked") && (
              <BlockedTable
                blocked={blocked}
                onUnblock={handleUnblockIP}
                publicDemoMode={publicDemo}
                loading={loading}
              />
            )}
          </div>
        )}
      </main>
    </div>
  );
}
