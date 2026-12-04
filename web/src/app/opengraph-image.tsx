import { ImageResponse } from "next/og";

export const runtime = "edge";
export const alt = "NetSentinel — Every packet read. Every attack stopped.";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          backgroundColor: "#0D0E0C",
          color: "#ECEAE3",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          padding: "64px",
          border: "1px solid #26271F",
          fontFamily: "sans-serif",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "12px",
            fontSize: "20px",
            color: "#FF6A2B",
            letterSpacing: "0.08em",
            textTransform: "uppercase",
          }}
        >
          NETWORK INTRUSION DETECTION · OPEN SOURCE
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
          <div
            style={{
              fontSize: "72px",
              fontWeight: 600,
              lineHeight: 1.05,
              letterSpacing: "-0.03em",
            }}
          >
            Every packet read. Every attack stopped.
          </div>
          <div style={{ fontSize: "26px", color: "#B7B5AC", maxWidth: "900px" }}>
            Raw-byte protocol parsers, 5-tuple TCP state tracking, CIC-IDS2017 ML
            scoring, and iptables / pf / eBPF-XDP mitigation.
          </div>
        </div>
        <div
          style={{
            display: "flex",
            gap: "48px",
            borderTop: "1px solid #26271F",
            paddingTop: "28px",
            fontSize: "22px",
            color: "#9A988F",
          }}
        >
          <span>19,531 pkt/s</span>
          <span>0.856 macro-F1</span>
          <span>0.31% benign FPR</span>
          <span>6 protocol detectors</span>
        </div>
      </div>
    ),
    { ...size }
  );
}
