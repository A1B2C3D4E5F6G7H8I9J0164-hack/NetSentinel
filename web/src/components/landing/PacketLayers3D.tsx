"use client";

import { Canvas, useFrame } from "@react-three/fiber";
import { Html } from "@react-three/drei";
import { useRef } from "react";
import * as THREE from "three";
import { useInView, useReducedMotion } from "@/hooks/useMotionPrefs";

const LAYERS = [
  { name: "L2 · Ethernet II", bytes: "14B Header (MAC + EtherType)", color: "#0ea5e9", baseY: -1.5 },
  { name: "L3 · IPv4", bytes: "20B Header (TTL, Proto, Src/Dst IP)", color: "#00f0ff", baseY: -0.5 },
  { name: "L4 · TCP", bytes: "20B Header (Ports, Seq/Ack, Flags)", color: "#22d3ee", baseY: 0.5 },
  { name: "L7 · Payload", bytes: "HTTP / DNS / Application Bytes", color: "#a5f3fc", baseY: 1.5 },
];

function LayersScene({ progress }: { progress: number }) {
  const groupRef = useRef<THREE.Group>(null);
  const spread = 0.25 + progress * 1.15;

  useFrame(({ camera }) => {
    camera.position.z = 7.2 - progress * 1.4;
    if (groupRef.current) {
      groupRef.current.rotation.y = -0.35 + progress * 0.45;
      groupRef.current.rotation.x = 0.28;
    }
  });

  return (
    <group ref={groupRef}>
      {LAYERS.map((layer, idx) => {
        const y = (idx - 1.5) * spread;
        return (
          <group key={layer.name} position={[0, y, 0]}>
            <mesh>
              <boxGeometry args={[3.2, 0.36, 2.0]} />
              <meshStandardMaterial
                color={layer.color}
                emissive={layer.color}
                emissiveIntensity={0.35}
                transparent
                opacity={0.78}
                roughness={0.2}
                metalness={0.6}
              />
            </mesh>
            <Html position={[2.2, 0, 0]} center>
              <div className="pointer-events-none select-none rounded border border-white/15 bg-[#05070b]/90 px-2.5 py-1 whitespace-nowrap">
                <div className="font-mono text-[11px] font-semibold text-[#00f0ff]">
                  {layer.name}
                </div>
                <div className="font-mono text-[10px] text-zinc-400">
                  {layer.bytes}
                </div>
              </div>
            </Html>
          </group>
        );
      })}
    </group>
  );
}

export default function PacketLayers3D({ progress }: { progress: number }) {
  const reducedMotion = useReducedMotion();
  const { ref, inView } = useInView();

  if (reducedMotion) {
    return (
      <div ref={ref} className="space-y-3 p-6">
        {LAYERS.map((l) => (
          <div
            key={l.name}
            className="rounded-lg border border-[#00f0ff]/30 bg-[#0b0f17] p-3 font-mono text-xs"
          >
            <div className="text-[#00f0ff] font-bold">{l.name}</div>
            <div className="text-zinc-400">{l.bytes}</div>
          </div>
        ))}
      </div>
    );
  }

  return (
    <div ref={ref} className="w-full h-full">
      <Canvas
        dpr={[1, 2]}
        frameloop={inView ? "always" : "never"}
        camera={{ position: [0.6, 0.6, 7.0], fov: 42 }}
        gl={{ antialias: true, alpha: true, powerPreference: "high-performance" }}
      >
        <ambientLight intensity={0.6} />
        <pointLight position={[4, 6, 5]} intensity={1.5} color="#00f0ff" />
        <LayersScene progress={progress} />
      </Canvas>
    </div>
  );
}
