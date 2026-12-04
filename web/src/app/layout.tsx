import type { Metadata } from "next";
import { IBM_Plex_Mono, IBM_Plex_Sans } from "next/font/google";
import "./globals.css";

const ibmPlexSans = IBM_Plex_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-ibm-plex-sans",
  display: "swap",
});

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500"],
  variable: "--font-ibm-plex-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "NetSentinel — Network Intrusion Detection & DDoS Mitigation",
  description:
    "NetSentinel parses raw traffic byte by byte, tracks every TCP connection, and blocks SYN floods, port scans and spoofing as they happen, on Linux and macOS.",
  openGraph: {
    title: "NetSentinel — Every packet read. Every attack stopped.",
    description:
      "Hand-written raw-byte protocol parsers, 5-tuple TCP state tracking, CIC-IDS2017 ML + rules, and iptables/pf/eBPF-XDP mitigation.",
    type: "website",
  },
  twitter: {
    card: "summary_large_image",
    title: "NetSentinel — Network Intrusion Detection",
    description:
      "Every packet read. Every attack stopped. Open-source IDS & DDoS mitigation for Linux and macOS.",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`${ibmPlexSans.variable} ${ibmPlexMono.variable} dark`}
    >
      <body className="font-sans bg-bg text-text selection:bg-accent/30 selection:text-text">
        {children}
      </body>
    </html>
  );
}
