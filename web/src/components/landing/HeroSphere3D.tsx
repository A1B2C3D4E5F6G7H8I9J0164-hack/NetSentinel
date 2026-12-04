"use client";

import { useMemo, useRef } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import { Line } from "@react-three/drei";
import { Bloom, EffectComposer } from "@react-three/postprocessing";
import * as THREE from "three";
import { useInView, useIsMobile, useReducedMotion } from "@/hooks/useMotionPrefs";

function SphereGraph({ simplified }: { simplified: boolean }) {
  const groupRef = useRef<THREE.Group>(null);
  const particlesRef = useRef<THREE.InstancedMesh>(null);
  const dummy = useMemo(() => new THREE.Object3D(), []);

  const { nodes, edges } = useMemo(() => {
    const count = simplified ? 18 : 34;
    const pts: THREE.Vector3[] = [];
    const phi = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < count; i++) {
      const y = 1 - (i / (count - 1)) * 2;
      const r = Math.sqrt(1 - y * y);
      const theta = phi * i;
      pts.push(new THREE.Vector3(Math.cos(theta) * r * 2.5, y * 2.5, Math.sin(theta) * r * 2.5));
    }
    const edgePairs: [THREE.Vector3, THREE.Vector3][] = [];
    for (let i = 0; i < pts.length; i++) {
      for (let j = i + 1; j < pts.length; j++) {
        if (pts[i].distanceTo(pts[j]) < (simplified ? 2.2 : 1.75)) {
          edgePairs.push([pts[i], pts[j]]);
        }
      }
    }
    return { nodes: pts, edges: edgePairs };
  }, [simplified]);

  const particleCount = simplified ? 24 : 72;

  useFrame(({ clock, pointer }) => {
    const t = clock.getElapsedTime();
    if (groupRef.current) {
      groupRef.current.rotation.y = t * 0.12 + pointer.x * 0.25;
      groupRef.current.rotation.x = pointer.y * 0.15;
    }
    const inst = particlesRef.current;
    if (inst && edges.length > 0) {
      for (let i = 0; i < particleCount; i++) {
        const [a, b] = edges[i % edges.length];
        const p = (t * 0.45 + i * 0.13) % 1;
        dummy.position.lerpVectors(a, b, p);
        dummy.scale.setScalar(0.04);
        dummy.updateMatrix();
        inst.setMatrixAt(i, dummy.matrix);
      }
      inst.instanceMatrix.needsUpdate = true;
    }
  });

  return (
    <group ref={groupRef}>
      {nodes.map((pos, idx) => (
        <mesh key={idx} position={pos}>
          <sphereGeometry args={[0.055, 10, 10]} />
          <meshBasicMaterial color={idx % 9 === 0 ? "#ff2a55" : "#00f0ff"} toneMapped={false} />
        </mesh>
      ))}
      {edges.map(([a, b], idx) => (
        <Line
          key={idx}
          points={[a, b]}
          color="#00f0ff"
          transparent
          opacity={0.16}
          lineWidth={1}
        />
      ))}
      <instancedMesh ref={particlesRef} args={[undefined, undefined, particleCount]}>
        <sphereGeometry args={[1, 6, 6]} />
        <meshBasicMaterial color="#00f0ff" toneMapped={false} />
      </instancedMesh>
    </group>
  );
}

export default function HeroSphere3D() {
  const reducedMotion = useReducedMotion();
  const isMobile = useIsMobile();
  const { ref, inView } = useInView();

  if (reducedMotion) {
    return (
      <div
        ref={ref}
        className="w-full h-full rounded-full border border-[#00f0ff]/30 bg-radial from-[#00f0ff]/15 to-transparent"
      />
    );
  }

  return (
    <div ref={ref} className="w-full h-full">
      <Canvas
        dpr={[1, 2]}
        frameloop={inView ? "always" : "never"}
        camera={{ position: [0, 0, 6.4], fov: 45 }}
        gl={{ antialias: true, alpha: true, powerPreference: "high-performance" }}
      >
        <SphereGraph simplified={isMobile} />
        <EffectComposer>
          <Bloom intensity={0.65} luminanceThreshold={0.4} mipmapBlur />
        </EffectComposer>
      </Canvas>
    </div>
  );
}
