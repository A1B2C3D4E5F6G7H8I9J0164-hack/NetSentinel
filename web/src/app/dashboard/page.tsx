"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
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

type TabId = "overview" | "alerts" | "topology" | "blocked" | "attack-lab";

export default function DashboardPage() {
  const router = useRouter();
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
            className="p-3 flex md:flex-col gap-1 overflow-x-auto"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`shrink-0 flex items-center gap-2.5 px-3 min-h-[44px] rounded-[6px] text-sm font-medium transition-colors cursor-pointer ${
                    active
                      ? "bg-panel border border-border-strong text-text"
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
              className="shrink-0 flex items-center gap-2.5 px-3 min-h-[44px] rounded-[6px] text-sm font-medium text-text-muted hover:bg-hover hover:text-text transition-colors"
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
      <main className="flex-1 min-w-0 p-4 sm:p-6 lg:p-8 space-y-6 max-w-[1200px]">
        {errorMsg && (
          <div className="rounded-[8px] border border-accent/60 bg-panel px-4 py-3 font-mono text-xs text-accent">
            {errorMsg}
          </div>
        )}

        {/* 4 KPI Tiles */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-[10px] border border-border bg-panel p-4">
            <div className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-faint">
              Packets / Sec
            </div>
            <div className="mt-2 font-mono text-2xl font-medium text-text">
              {stats?.pps ?? 0}
            </div>
            <div className="font-mono text-[11px] text-text-muted mt-1">
              {(stats?.total_packets ?? 0).toLocaleString()} total
            </div>
          </div>

          <div className="rounded-[10px] border border-border bg-panel p-4">
            <div className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-faint">
              Active Flows
            </div>
            <div className="mt-2 font-mono text-2xl font-medium text-text">
              {stats?.active_flows ?? 0}
            </div>
            <div className="font-mono text-[11px] text-accent mt-1">
              {stats?.half_open_tcp ?? 0} SYN half-open
            </div>
          </div>

          <div className="rounded-[10px] border border-border bg-panel p-4">
            <div className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-faint">
              Alerts Fired
            </div>
            <div className="mt-2 font-mono text-2xl font-medium text-accent">
              {stats?.alerts_count ?? 0}
            </div>
            <div className="font-mono text-[11px] text-text-muted mt-1">
              {stats?.avg_detection_latency_ms ?? 0} ms avg parse
            </div>
          </div>

          <div className="rounded-[10px] border border-border bg-panel p-4">
            <div className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-faint">
              Blocked IPs
            </div>
            <div className="mt-2 font-mono text-2xl font-medium text-text">
              {stats?.blocked_count ?? 0}
            </div>
            <div className="font-mono text-[11px] text-text-muted mt-1">
              {stats?.firewall_backend ?? "auto"}
            </div>
          </div>
        </div>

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
