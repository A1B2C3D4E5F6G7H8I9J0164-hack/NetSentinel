"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import Lenis from "lenis";
import { Shield, Github } from "lucide-react";
import { api } from "@/lib/api";
import type { ModelMetrics, ReplayBenchmark } from "@/lib/types";
import { useReducedMotion } from "@/hooks/useMotionPrefs";
import LiveTracePanel from "@/components/landing/LiveTracePanel";
import PacketAnatomySection from "@/components/landing/PacketAnatomySection";

const PIPELINE_STEPS = [
  {
    num: "→ 01",
    title: "Capture",
    desc: "libpcap on macOS BPF devices, AF_PACKET on Linux.",
  },
  {
    num: "→ 02",
    title: "Parse",
    desc: "Hand-written decoders for Ethernet, ARP, IPv4, TCP, UDP, ICMP and DNS.",
  },
  {
    num: "→ 03",
    title: "Track",
    desc: "Flows by 5-tuple, with a TCP state machine per connection.",
  },
  {
    num: "→ 04",
    title: "Detect",
    desc: "Sliding-window rules plus a Random Forest and Isolation Forest.",
  },
  {
    num: "→ 05",
    title: "Block",
    desc: "iptables, pf or an eBPF/XDP program, with automatic unblock.",
  },
];

const ATTACKS = [
  {
    layer: "TCP · LAYER 4",
    name: "SYN flood",
    desc: "Floods a server with handshake openings it never completes, filling its connection queue.",
    signal: "signal: half-open count per source",
  },
  {
    layer: "TCP · LAYER 4",
    name: "Port scan",
    desc: "Probes many ports in quick succession to map which services are open.",
    signal: "signal: distinct ports per source per window",
  },
  {
    layer: "ARP · LAYER 2",
    name: "ARP spoofing",
    desc: "Claims another host's IP address to intercept its traffic on the local network.",
    signal: "signal: one IP mapped to several MACs",
  },
  {
    layer: "UDP · DNS",
    name: "DNS amplification",
    desc: "Sends small spoofed queries that trigger large responses aimed at a victim.",
    signal: "signal: response-to-query byte ratio",
  },
  {
    layer: "ICMP · LAYER 3",
    name: "ICMP flood",
    desc: "Overwhelms a host with echo requests until it spends all its time replying.",
    signal: "signal: echo-request rate per source",
  },
  {
    layer: "UDP · LAYER 4",
    name: "UDP flood",
    desc: "Sprays datagrams at random ports, forcing the target to answer each one.",
    signal: "signal: datagram rate per source",
  },
];

export default function LandingPage() {
  const reducedMotion = useReducedMotion();
  const statsRef = useRef<HTMLDivElement>(null);
  const [metrics, setMetrics] = useState<ModelMetrics | null>(null);
  const [replay, setReplay] = useState<ReplayBenchmark | null>(null);
  const [ppsDisplay, setPpsDisplay] = useState(19531);

  useEffect(() => {
    api.getModelMetrics().then(setMetrics).catch(() => {});
    api
      .getBenchmarks()
      .then((b) => {
        if (b?.replay) setReplay(b.replay);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (reducedMotion) return;
    gsap.registerPlugin(ScrollTrigger);

    const lenis = new Lenis({ duration: 1.1, smoothWheel: true });
    lenis.on("scroll", ScrollTrigger.update);
    const tick = (time: number) => lenis.raf(time * 1000);
    gsap.ticker.add(tick);
    gsap.ticker.lagSmoothing(0);

    const ctx = gsap.context(() => {
      gsap.utils.toArray<HTMLElement>(".reveal-up").forEach((el) => {
        gsap.from(el, {
          y: 16,
          opacity: 0,
          duration: 0.6,
          ease: "power2.out",
          scrollTrigger: { trigger: el, start: "top 88%", once: true },
        });
      });

      if (statsRef.current) {
        const counter = { val: 0 };
        gsap.to(counter, {
          val: 19531,
          duration: 0.9,
          ease: "power2.out",
          scrollTrigger: { trigger: statsRef.current, start: "top 85%", once: true },
          onUpdate: () => setPpsDisplay(Math.round(counter.val)),
        });
      }
    });

    return () => {
      ctx.revert();
      gsap.ticker.remove(tick);
      lenis.destroy();
    };
  }, [reducedMotion]);

  const macroF1 = metrics?.random_forest.macro_f1 ?? 0.856;
  const benignFpr = ((metrics?.random_forest.false_positive_rate ?? 0.0031) * 100).toFixed(2);
  const perClass = metrics?.random_forest.per_class;

  return (
    <div className="min-h-screen bg-bg text-text">
      {/* 1. NAV */}
      <header className="sticky top-0 z-40 border-b border-border bg-bg/95 backdrop-blur-sm">
        <div className="max-w-[1200px] mx-auto px-6 h-16 flex items-center justify-between gap-4">
          <Link href="/" className="flex items-center gap-2.5 min-h-[44px]">
            <Shield className="h-5 w-5 text-accent" strokeWidth={1.6} />
            <span className="font-semibold tracking-tight text-base">
              NetSentinel
            </span>
          </Link>

          <nav className="hidden md:flex items-center gap-7 text-sm text-text-secondary">
            <a href="#pipeline" className="hover:text-text transition-colors">
              How it works
            </a>
            <a href="#packet-anatomy" className="hover:text-text transition-colors">
              Packet anatomy
            </a>
            <a href="#attacks" className="hover:text-text transition-colors">
              Attacks
            </a>
            <a href="#results" className="hover:text-text transition-colors">
              Results
            </a>
          </nav>

          <div className="flex items-center gap-2.5">
            <a
              href="https://github.com/adityarana19/NetSentinel"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-2 rounded-[6px] border border-border-strong bg-panel hover:bg-hover px-3.5 min-h-[44px] text-sm font-medium text-text transition-colors"
            >
              <Github className="h-4 w-4" strokeWidth={1.6} />
              <span className="hidden sm:inline">GitHub</span>
            </a>
            <Link
              href="/dashboard"
              className="inline-flex items-center rounded-[6px] bg-accent hover:opacity-90 px-4 min-h-[44px] text-sm font-medium text-bg transition-opacity"
            >
              Open console
            </Link>
          </div>
        </div>
      </header>

      {/* 2. HERO */}
      <section className="py-20 sm:py-28">
        <div className="max-w-[1200px] mx-auto px-6 grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
          <div className="lg:col-span-6 space-y-6">
            <div className="font-mono text-[13px] uppercase tracking-[0.08em] text-accent">
              NETWORK INTRUSION DETECTION · OPEN SOURCE
            </div>
            <h1 className="text-4xl sm:text-6xl lg:text-[68px] font-semibold tracking-[-0.03em] leading-[1.03]">
              Every packet read.
              <br />
              Every attack stopped.
            </h1>
            <p className="text-text-secondary text-base sm:text-lg leading-relaxed max-w-xl">
              NetSentinel parses raw traffic byte by byte, tracks every TCP
              connection, and blocks SYN floods, port scans and spoofing as they
              happen, on Linux and macOS.
            </p>
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Link
                href="/dashboard"
                className="inline-flex items-center rounded-[6px] bg-accent hover:opacity-90 px-5 min-h-[44px] text-sm font-medium text-bg transition-opacity"
              >
                Open the console
              </Link>
              <a
                href="#results"
                className="inline-flex items-center rounded-[6px] border border-border-strong bg-panel hover:bg-hover px-5 min-h-[44px] text-sm font-medium text-text transition-colors"
              >
                See the results
              </a>
            </div>
            <div className="font-mono text-xs text-text-faint pt-1">
              $ docker compose up --build
            </div>
          </div>

          <div className="lg:col-span-6">
            <LiveTracePanel />
          </div>
        </div>
      </section>

      {/* 3. STATS STRIP */}
      <section ref={statsRef} className="border-t border-border py-14">
        <div className="max-w-[1200px] mx-auto px-6 grid grid-cols-2 lg:grid-cols-4 gap-8">
          <div>
            <div className="font-mono text-3xl sm:text-4xl font-medium tracking-tight text-text">
              {ppsDisplay.toLocaleString()}
              <span className="text-base text-text-muted ml-1">pkt/s</span>
            </div>
            <div className="text-xs text-text-muted mt-1.5">
              single-threaded parse + track + detect
            </div>
          </div>
          <div>
            <div className="font-mono text-3xl sm:text-4xl font-medium tracking-tight text-text">
              {macroF1.toFixed(3)}
            </div>
            <div className="text-xs text-text-muted mt-1.5">
              macro-F1 on attack types never seen in training
            </div>
          </div>
          <div>
            <div className="font-mono text-3xl sm:text-4xl font-medium tracking-tight text-text">
              {benignFpr}%
            </div>
            <div className="text-xs text-text-muted mt-1.5">
              false-positive rate on benign traffic
            </div>
          </div>
          <div>
            <div className="font-mono text-3xl sm:text-4xl font-medium tracking-tight text-text">
              6
            </div>
            <div className="text-xs text-text-muted mt-1.5">
              protocol-level attack detectors
            </div>
          </div>
        </div>
      </section>

      {/* 4. PIPELINE */}
      <section id="pipeline" className="border-t border-border py-28">
        <div className="max-w-[1200px] mx-auto px-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-end mb-14 reveal-up">
            <div className="lg:col-span-6">
              <div className="font-mono text-[13px] uppercase tracking-[0.08em] text-accent mb-3">
                01 · PIPELINE
              </div>
              <h2 className="text-3xl sm:text-[44px] font-semibold tracking-[-0.03em] leading-[1.1]">
                From the wire to a verdict
              </h2>
            </div>
            <p className="lg:col-span-6 text-text-secondary text-base leading-relaxed">
              Each packet passes through five stages. Rules catch known attack
              shapes instantly; the model scores whole flows for anything that
              looks wrong.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-6 border-t border-border pt-10 reveal-up">
            {PIPELINE_STEPS.map((s) => (
              <div key={s.num} className="space-y-2.5">
                <div className="font-mono text-xs text-accent">{s.num}</div>
                <h3 className="text-lg font-semibold text-text">{s.title}</h3>
                <p className="text-sm text-text-muted leading-relaxed">
                  {s.desc}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 5. PACKET ANATOMY */}
      <PacketAnatomySection />

      {/* 6. ATTACKS */}
      <section id="attacks" className="border-t border-border py-28">
        <div className="max-w-[1200px] mx-auto px-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-end mb-14 reveal-up">
            <div className="lg:col-span-6">
              <div className="font-mono text-[13px] uppercase tracking-[0.08em] text-accent mb-3">
                03 · DETECTION
              </div>
              <h2 className="text-3xl sm:text-[44px] font-semibold tracking-[-0.03em] leading-[1.1]">
                Six attacks, caught at the protocol level
              </h2>
            </div>
            <p className="lg:col-span-6 text-text-secondary text-base leading-relaxed">
              Each detector looks for the exact way an attack abuses a protocol,
              and every alert explains the evidence in plain English.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 border-t border-l border-border rounded-[10px] overflow-hidden reveal-up">
            {ATTACKS.map((atk) => (
              <div
                key={atk.name}
                className="border-r border-b border-border bg-surface p-6 flex flex-col justify-between gap-6"
              >
                <div>
                  <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-text-faint mb-3">
                    {atk.layer}
                  </div>
                  <h3 className="text-lg font-semibold text-text mb-2">
                    {atk.name}
                  </h3>
                  <p className="text-sm text-text-muted leading-relaxed">
                    {atk.desc}
                  </p>
                </div>
                <div className="font-mono text-xs text-text-secondary pt-3 border-t border-border">
                  {atk.signal}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 7. RESULTS */}
      <section id="results" className="border-t border-border py-28">
        <div className="max-w-[1200px] mx-auto px-6 grid grid-cols-1 lg:grid-cols-12 gap-12 items-start">
          <div className="lg:col-span-5 space-y-5 reveal-up">
            <div className="font-mono text-[13px] uppercase tracking-[0.08em] text-accent">
              04 · RESULTS
            </div>
            <h2 className="text-3xl sm:text-[44px] font-semibold tracking-[-0.03em] leading-[1.1]">
              Tested on attacks it had never seen
            </h2>
            <p className="text-text-secondary text-base leading-relaxed">
              Trained on Monday to Wednesday of CIC-IDS2017. Tested on Thursday
              and Friday, which bring DDoS, port scans, botnets and web attacks
              absent from training. No random split, no leaked identifiers.
            </p>
            <p className="text-sm text-text-muted leading-relaxed">
              The model misses most port scans it was never shown. That gap is
              why the rule-based detectors run alongside it.
            </p>
          </div>

          <div className="lg:col-span-7 space-y-4 reveal-up">
            {/* Classification table */}
            <div className="rounded-[10px] border border-border bg-panel p-5">
              <div className="font-mono text-xs text-text-faint border-b border-border pb-3 mb-4">
                Held-out Thu–Fri ·{" "}
                {(metrics?.test_samples ?? 722263).toLocaleString()} flows ·
                Random Forest
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead>
                    <tr className="text-text-faint border-b border-border">
                      <th className="py-2 pr-4 font-normal">Class</th>
                      <th className="py-2 pr-4 font-normal text-right">Precision</th>
                      <th className="py-2 pr-4 font-normal text-right">Recall</th>
                      <th className="py-2 font-normal text-right">F1</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    <tr>
                      <td className="py-2.5 pr-4 text-text">Benign</td>
                      <td className="py-2.5 pr-4 text-right text-text-secondary">
                        {(perClass?.BENIGN.precision ?? 0.92).toFixed(3)}
                      </td>
                      <td className="py-2.5 pr-4 text-right text-text-secondary">
                        {(perClass?.BENIGN.recall ?? 0.997).toFixed(3)}
                      </td>
                      <td className="py-2.5 text-right text-text">
                        {(perClass?.BENIGN.f1 ?? 0.957).toFixed(3)}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2.5 pr-4 text-text">Attack</td>
                      <td className="py-2.5 pr-4 text-right text-text-secondary">
                        {(perClass?.ATTACK.precision ?? 0.978).toFixed(3)}
                      </td>
                      <td className="py-2.5 pr-4 text-right text-text-secondary">
                        {(perClass?.ATTACK.recall ?? 0.614).toFixed(3)}
                      </td>
                      <td className="py-2.5 text-right text-text">
                        {(perClass?.ATTACK.f1 ?? 0.755).toFixed(3)}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2.5 pr-4 text-accent">Macro average</td>
                      <td className="py-2.5 pr-4 text-right text-text-faint">—</td>
                      <td className="py-2.5 pr-4 text-right text-text-faint">—</td>
                      <td className="py-2.5 text-right text-accent">
                        {macroF1.toFixed(3)}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            {/* Recall on unseen attack families */}
            <div className="rounded-[10px] border border-border bg-panel p-5 space-y-3">
              <div className="font-mono text-xs text-text-faint">
                Recall on unseen attack families
              </div>
              <div className="space-y-2.5 font-mono text-xs">
                <div className="grid grid-cols-12 items-center gap-3">
                  <span className="col-span-3 text-text-secondary">DDoS</span>
                  <div className="col-span-7 h-1.5 bg-hover rounded-full overflow-hidden">
                    <div className="h-full bg-text" style={{ width: "63.6%" }} />
                  </div>
                  <span className="col-span-2 text-right text-text">63.6%</span>
                </div>
                <div className="grid grid-cols-12 items-center gap-3">
                  <span className="col-span-3 text-text-secondary">PortScan</span>
                  <div className="col-span-7 h-1.5 bg-hover rounded-full overflow-hidden">
                    <div className="h-full bg-accent" style={{ width: "20.1%" }} />
                  </div>
                  <span className="col-span-2 text-right text-text">20.1%</span>
                </div>
              </div>
            </div>

            {/* Per-attack replay latency */}
            {replay?.attacks && replay.attacks.length > 0 && (
              <div className="rounded-[10px] border border-border bg-panel p-5">
                <div className="font-mono text-xs text-text-faint border-b border-border pb-3 mb-3">
                  PCAP replay detection & time-to-block latency
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono text-xs">
                    <thead>
                      <tr className="text-text-faint border-b border-border">
                        <th className="py-1.5 pr-4 font-normal">Attack</th>
                        <th className="py-1.5 pr-4 font-normal text-right">Detect</th>
                        <th className="py-1.5 font-normal text-right">Block</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {replay.attacks.map((row) => (
                        <tr key={row.attack_type}>
                          <td className="py-2 pr-4 text-text-secondary">
                            {row.attack_type}
                          </td>
                          <td className="py-2 pr-4 text-right text-text">
                            {row.detection_latency_ms} ms
                          </td>
                          <td className="py-2 text-right text-accent">
                            {row.time_to_block_ms} ms
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* 8. MITIGATION */}
      <section className="border-t border-border py-28">
        <div className="max-w-[1200px] mx-auto px-6">
          <div className="font-mono text-[13px] uppercase tracking-[0.08em] text-accent mb-3">
            05 · MITIGATION
          </div>
          <h2 className="text-3xl sm:text-[44px] font-semibold tracking-[-0.03em] leading-[1.1] mb-12">
            One blocking API, three firewalls
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 reveal-up">
            {[
              {
                env: "LINUX",
                name: "iptables",
                desc: "Drop rules per source IP, removed automatically when the block expires.",
              },
              {
                env: "MACOS",
                name: "pf anchors",
                desc: "Uses the packet filter built into macOS, scoped to its own anchor.",
              },
              {
                env: "LINUX KERNEL",
                name: "eBPF / XDP",
                desc: "Drops blocked sources in the network driver, before the kernel stack.",
              },
            ].map((fw) => (
              <div
                key={fw.name}
                className="rounded-[10px] border border-border bg-panel p-6 space-y-2.5"
              >
                <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-text-faint">
                  {fw.env}
                </div>
                <h3 className="text-lg font-semibold text-text">{fw.name}</h3>
                <p className="text-sm text-text-muted leading-relaxed">
                  {fw.desc}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 9. FINAL CTA & FOOTER */}
      <section className="border-t border-border py-28">
        <div className="max-w-[1200px] mx-auto px-6 max-w-2xl">
          <h2 className="text-3xl sm:text-[44px] font-semibold tracking-[-0.03em] leading-[1.1] mb-4">
            Launch an attack. Watch it get caught.
          </h2>
          <p className="text-text-secondary text-base leading-relaxed mb-8">
            The attack lab runs hping3, nmap and Scapy inside an isolated Docker
            network, so you can see every detector fire safely.
          </p>
          <div className="flex flex-wrap items-center gap-3">
            <Link
              href="/dashboard"
              className="inline-flex items-center rounded-[6px] bg-accent hover:opacity-90 px-5 min-h-[44px] text-sm font-medium text-bg transition-opacity"
            >
              Open the console
            </Link>
            <a
              href="https://github.com/adityarana19/NetSentinel"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center rounded-[6px] border border-border-strong bg-panel hover:bg-hover px-5 min-h-[44px] text-sm font-medium text-text transition-colors"
            >
              Read the source
            </a>
          </div>
        </div>
      </section>

      <footer className="border-t border-border py-8">
        <div className="max-w-[1200px] mx-auto px-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 font-mono text-xs text-text-faint">
          <span>NetSentinel · built by Aditya Rana</span>
          <span>Python · Scapy · scikit-learn · FastAPI · Next.js</span>
        </div>
      </footer>
    </div>
  );
}
