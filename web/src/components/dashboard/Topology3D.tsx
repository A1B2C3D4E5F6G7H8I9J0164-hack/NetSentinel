"use client";

import { useMemo, useRef } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import { Html, Line, OrbitControls } from "@react-three/drei";
import { Bloom, EffectComposer } from "@react-three/postprocessing";
import * as THREE from "three";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import type { TopologyData, TopologyEdge, TopologyNode } from "@/lib/types";
import { useInView, useIsMobile, useReducedMotion } from "@/hooks/useMotionPrefs";

interface PositionedNode extends TopologyNode {
  pos: [number, number, number];
}

function layoutNodes(nodes: TopologyNode[]): PositionedNode[] {
  const others = nodes.filter((n) => n.role !== "victim" && n.role !== "sentinel");
  return nodes.map((node) => {
    if (node.role === "victim") return { ...node, pos: [1.6, 0, 0] };
    if (node.role === "sentinel") return { ...node, pos: [-1.6, 0, 0] };
    const idx = others.findIndex((o) => o.id === node.id);
    const angle = (idx / Math.max(1, others.length)) * Math.PI * 2;
    const radius = 4.2;
    return {
      ...node,
      pos: [
        Math.cos(angle) * radius,
        Math.sin(angle * 2) * 0.9,
        Math.sin(angle) * radius,
      ],
    };
  });
}

function NodeMesh({ node }: { node: PositionedNode }) {
  const meshRef = useRef<THREE.Mesh>(null);
  const shieldRef = useRef<THREE.Mesh>(null);

  useFrame(({ clock }) => {
    const t = clock.getElapsedTime();
    if (meshRef.current) {
      if (node.attacking && !node.blocked) {
        const s = 1 + Math.sin(t * 7) * 0.18;
        meshRef.current.scale.setScalar(s);
      } else {
        meshRef.current.scale.setScalar(1);
      }
      meshRef.current.rotation.y = t * 0.4;
    }
    if (shieldRef.current && node.blocked) {
      shieldRef.current.rotation.y = -t * 0.6;
      shieldRef.current.rotation.x = t * 0.3;
    }
  });

  const color =
    node.attacking || node.role === "attacker"
      ? "#ff2a55"
      : node.role === "sentinel" || node.role === "victim"
      ? "#00f0ff"
      : "#64748b";

  return (
    <group position={node.pos}>
      <mesh ref={meshRef}>
        {node.role === "sentinel" ? (
          <octahedronGeometry args={[0.45, 0]} />
        ) : (
          <sphereGeometry args={[node.role === "victim" ? 0.42 : 0.28, 24, 24]} />
        )}
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={node.attacking || node.role === "sentinel" ? 1.8 : 0.8}
          roughness={0.25}
          metalness={0.5}
        />
      </mesh>

      {node.blocked && (
        <mesh ref={shieldRef}>
          <icosahedronGeometry args={[0.55, 1]} />
          <meshBasicMaterial color="#00f0ff" wireframe transparent opacity={0.65} />
        </mesh>
      )}

      <Html distanceFactor={10} position={[0, 0.65, 0]} center>
        <div className="pointer-events-none select-none rounded bg-[#05070b]/85 border border-white/15 px-2 py-0.5 text-[10px] font-mono whitespace-nowrap text-zinc-200">
          {node.label}
          {node.blocked && <span className="ml-1 text-[#00f0ff]">[BLOCKED]</span>}
        </div>
      </Html>
    </group>
  );
}

function FlowParticles({
  edges,
  nodeMap,
}: {
  edges: TopologyEdge[];
  nodeMap: Map<string, PositionedNode>;
}) {
  const meshRef = useRef<THREE.InstancedMesh>(null);
  const dummy = useMemo(() => new THREE.Object3D(), []);
  const color = useMemo(() => new THREE.Color(), []);

  const activeEdges = useMemo(
    () =>
      edges
        .filter((e) => nodeMap.has(e.source) && nodeMap.has(e.target))
        .slice(0, 40),
    [edges, nodeMap]
  );

  useFrame(({ clock }) => {
    const inst = meshRef.current;
    if (!inst) return;
    const t = clock.getElapsedTime();

    for (let i = 0; i < 40; i++) {
      const edge = activeEdges[i];
      if (!edge) {
        dummy.scale.setScalar(0);
        dummy.updateMatrix();
        inst.setMatrixAt(i, dummy.matrix);
        continue;
      }
      const src = nodeMap.get(edge.source)!.pos;
      const dst = nodeMap.get(edge.target)!.pos;
      const speed = edge.malicious ? 1.6 : 0.7;
      const progress = (t * speed + i * 0.17) % 1;

      dummy.position.set(
        src[0] + (dst[0] - src[0]) * progress,
        src[1] + (dst[1] - src[1]) * progress,
        src[2] + (dst[2] - src[2]) * progress
      );
      dummy.scale.setScalar(edge.malicious ? 0.09 : 0.06);
      dummy.updateMatrix();
      inst.setMatrixAt(i, dummy.matrix);

      color.set(edge.malicious ? "#ff2a55" : "#00f0ff");
      inst.setColorAt(i, color);
    }
    inst.instanceMatrix.needsUpdate = true;
    if (inst.instanceColor) inst.instanceColor.needsUpdate = true;
  });

  return (
    <instancedMesh ref={meshRef} args={[undefined, undefined, 40]}>
      <sphereGeometry args={[1, 8, 8]} />
      <meshBasicMaterial toneMapped={false} />
    </instancedMesh>
  );
}

export default function Topology3D({ data }: { data: TopologyData }) {
  const reducedMotion = useReducedMotion();
  const isMobile = useIsMobile();
  const { ref, inView } = useInView();

  const positioned = useMemo(() => layoutNodes(data.nodes), [data.nodes]);
  const nodeMap = useMemo(
    () => new Map(positioned.map((n) => [n.id, n])),
    [positioned]
  );

  if (reducedMotion || isMobile) {
    return (
      <div
        ref={ref}
        className="h-[340px] rounded-xl border border-white/10 bg-[#0b0f17]/80 p-4 overflow-y-auto"
      >
        <div className="flex items-center justify-between mb-3">
          <span className="font-mono text-xs text-zinc-400 uppercase">
            Network Topology (2D Accessible View)
          </span>
          <span className="font-mono text-xs text-[#00f0ff]">
            {data.nodes.length} hosts / {data.edges.length} flows
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          {data.nodes.map((node) => (
            <div
              key={node.id}
              className={`rounded-lg border px-3 py-2 flex items-center justify-between font-mono text-xs ${
                node.attacking
                  ? "border-[#ff2a55]/40 bg-[#ff2a55]/10 text-[#ff2a55]"
                  : "border-white/10 bg-black/30 text-zinc-200"
              }`}
            >
              <div className="flex items-center gap-2">
                {node.attacking ? (
                  <ShieldAlert className="h-4 w-4 text-[#ff2a55]" />
                ) : (
                  <ShieldCheck className="h-4 w-4 text-[#00f0ff]" />
                )}
                <span>{node.label}</span>
              </div>
              <span className="text-[10px] uppercase opacity-80">
                {node.blocked ? "BLOCKED" : node.role}
              </span>
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div
      ref={ref}
      className="relative h-[380px] rounded-xl border border-white/10 bg-[#070a10] overflow-hidden"
    >
      <div className="absolute top-3 left-4 z-10 flex items-center gap-3 pointer-events-none">
        <span className="font-mono text-xs uppercase tracking-wider text-zinc-400">
          Live 3D Network Topology
        </span>
        <span className="font-mono text-[11px] text-[#00f0ff] bg-[#00f0ff]/10 px-2 py-0.5 rounded border border-[#00f0ff]/20">
          {data.nodes.length} nodes · {data.edges.length} flows
        </span>
      </div>

      <Canvas
        dpr={[1, 2]}
        frameloop={inView ? "always" : "never"}
        camera={{ position: [0, 4.5, 8.2], fov: 45 }}
        gl={{ antialias: true, powerPreference: "high-performance" }}
      >
        <color attach="background" args={["#070a10"]} />
        <ambientLight intensity={0.4} />
        <pointLight position={[5, 8, 5]} intensity={1.5} color="#00f0ff" />

        {positioned.map((node) => (
          <NodeMesh key={node.id} node={node} />
        ))}

        {data.edges.slice(0, 40).map((edge, idx) => {
          const s = nodeMap.get(edge.source);
          const d = nodeMap.get(edge.target);
          if (!s || !d) return null;
          return (
            <Line
              key={`${edge.source}-${edge.target}-${idx}`}
              points={[s.pos, d.pos]}
              color={edge.malicious ? "#ff2a55" : "#1e293b"}
              lineWidth={edge.malicious ? 1.8 : 1}
              transparent
              opacity={edge.malicious ? 0.75 : 0.45}
            />
          );
        })}

        <FlowParticles edges={data.edges} nodeMap={nodeMap} />
        <OrbitControls enablePan={false} maxDistance={14} minDistance={4} />
        <EffectComposer>
          <Bloom intensity={0.7} luminanceThreshold={0.4} mipmapBlur />
        </EffectComposer>
      </Canvas>
    </div>
  );
}
