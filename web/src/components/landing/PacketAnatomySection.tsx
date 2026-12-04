"use client";

import { useEffect, useRef, useState } from "react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useReducedMotion } from "@/hooks/useMotionPrefs";

const BYTES = [
  "02", "42", "ac", "1c", "00", "0a", "02", "42", "ac", "1c", "00", "14", "08", "00",
  "45", "00", "00", "28", "1c", "46", "40", "00", "40", "06", "b1", "e6", "ac", "1c",
  "00", "14", "ac", "1c", "00", "0a", "c8", "3a", "00", "50", "00", "00", "03", "e8",
  "00", "00", "00", "00", "50", "02", "72", "10", "a3", "f1", "00", "00",
];

function getLayerIndex(byteIdx: number): 0 | 1 | 2 {
  if (byteIdx < 14) return 0; // Ethernet II (14 bytes)
  if (byteIdx < 34) return 1; // IPv4 (20 bytes)
  return 2; // TCP (20 bytes)
}

const LAYER_CARDS = [
  {
    id: 0,
    title: "L2 · ETHERNET II",
    size: "14 bytes",
    rows: [
      ["Destination MAC", "02:42:ac:1c:00:0a"],
      ["EtherType", "0x0800 (IPv4)"],
    ],
  },
  {
    id: 1,
    title: "L3 · IPv4",
    size: "20 bytes",
    rows: [
      ["Source → Dest", "172.28.0.20 → 172.28.0.10"],
      ["TTL · Protocol", "64 · 6 (TCP)"],
    ],
  },
  {
    id: 2,
    title: "L4 · TCP",
    size: "20 bytes",
    rows: [
      ["Ports", "51258 → 80"],
      ["Flags", "0x02 · SYN"],
      ["Sequence", "1000"],
    ],
  },
];

export default function PacketAnatomySection() {
  const reducedMotion = useReducedMotion();
  const sectionRef = useRef<HTMLElement>(null);
  const [activeLayer, setActiveLayer] = useState<number>(2);

  useEffect(() => {
    if (reducedMotion || !sectionRef.current) return;
    gsap.registerPlugin(ScrollTrigger);

    const ctx = gsap.context(() => {
      ScrollTrigger.create({
        trigger: sectionRef.current,
        start: "top top",
        end: "+=110%",
        pin: true,
        scrub: true,
        onUpdate: (self) => {
          const p = self.progress;
          if (p < 0.33) setActiveLayer(0);
          else if (p < 0.66) setActiveLayer(1);
          else setActiveLayer(2);
        },
      });
    });

    return () => ctx.revert();
  }, [reducedMotion]);

  const rows: string[][] = [];
  for (let i = 0; i < BYTES.length; i += 16) {
    rows.push(BYTES.slice(i, i + 16));
  }

  return (
    <section
      id="packet-anatomy"
      ref={sectionRef}
      className="border-t border-border py-28"
    >
      <div className="max-w-[1200px] mx-auto px-6">
        <div className="font-mono text-[13px] uppercase tracking-[0.08em] text-accent mb-4">
          02 · PACKET ANATOMY
        </div>
        <h2 className="text-3xl sm:text-[44px] font-semibold tracking-[-0.03em] leading-[1.1] mb-4">
          54 bytes, decoded by hand
        </h2>
        <p className="text-text-secondary text-base max-w-2xl mb-12">
          No black-box parsing. Every header is unpacked from raw bytes with{" "}
          <code className="font-mono text-text">struct.unpack</code> and checked
          against Scapy in the test suite. This is the SYN packet that starts
          every TCP connection.
        </p>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
          {/* Hex dump card */}
          <div className="rounded-[10px] border border-border bg-panel p-6">
            <div className="font-mono text-xs text-text-faint border-b border-border pb-3 mb-5">
              example frame · hex
            </div>

            <div className="space-y-2.5 font-mono text-xs sm:text-sm overflow-x-auto">
              {rows.map((rowBytes, rowIdx) => {
                const offset = (rowIdx * 16).toString(16).padStart(4, "0");
                return (
                  <div key={offset} className="flex items-center gap-4">
                    <span className="text-text-faint select-none">{offset}</span>
                    <div className="flex flex-wrap gap-x-2 gap-y-1">
                      {rowBytes.map((b, colIdx) => {
                        const absIdx = rowIdx * 16 + colIdx;
                        const layer = getLayerIndex(absIdx);
                        const isActive = layer === activeLayer;
                        const baseColor =
                          layer === 0
                            ? "text-text-muted"
                            : layer === 1
                            ? "text-text"
                            : "text-accent";
                        return (
                          <span
                            key={absIdx}
                            className={`px-0.5 rounded-[3px] transition-colors ${baseColor} ${
                              isActive
                                ? "bg-hover ring-1 ring-border-strong"
                                : "opacity-55"
                            }`}
                          >
                            {b}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="mt-6 pt-4 border-t border-border flex flex-wrap gap-5 font-mono text-xs">
              {[
                { idx: 0, label: "Ethernet", dot: "bg-text-muted" },
                { idx: 1, label: "IPv4", dot: "bg-text" },
                { idx: 2, label: "TCP", dot: "bg-accent" },
              ].map((item) => (
                <button
                  key={item.idx}
                  type="button"
                  onClick={() => setActiveLayer(item.idx)}
                  className={`inline-flex items-center gap-2 min-h-[44px] cursor-pointer ${
                    activeLayer === item.idx ? "text-text" : "text-text-faint"
                  }`}
                >
                  <span className={`h-2 w-2 rounded-[2px] ${item.dot}`} />
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          {/* Decoded OSI cards */}
          <div className="space-y-4">
            {LAYER_CARDS.map((card) => {
              const isActive = card.id === activeLayer;
              return (
                <button
                  key={card.id}
                  type="button"
                  onClick={() => setActiveLayer(card.id)}
                  className={`w-full text-left rounded-[10px] border p-5 transition-colors cursor-pointer ${
                    isActive
                      ? "border-accent bg-panel"
                      : "border-border bg-surface hover:border-border-strong"
                  }`}
                >
                  <div className="flex items-center justify-between font-mono text-xs mb-3">
                    <span className={isActive ? "text-accent" : "text-text-muted"}>
                      {card.title}
                    </span>
                    <span className="text-text-faint">{card.size}</span>
                  </div>
                  <div className="space-y-2 font-mono text-xs">
                    {card.rows.map(([k, v]) => (
                      <div key={k} className="flex items-center justify-between gap-4">
                        <span className="text-text-faint">{k}</span>
                        <span className="text-text">{v}</span>
                      </div>
                    ))}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
