"use client";

import { useMemo, useRef } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import * as THREE from "three";
import { useInView, useReducedMotion } from "@/hooks/useMotionPrefs";

function AttackScene({ progress }: { progress: number }) {
  const particlesRef = useRef<THREE.InstancedMesh>(null);
  const shieldRef = useRef<THREE.Mesh>(null);
  const dummy = useMemo(() => new THREE.Object3D(), []);
  const shieldActive = progress > 0.45;
  const shieldScale = shieldActive ? Math.min(1, (progress - 0.45) * 3.5) : 0.001;

  useFrame(({ clock }) => {
    const t = clock.getElapsedTime();
    if (shieldRef.current) {
      shieldRef.current.scale.setScalar(shieldScale * 1.45);
      shieldRef.current.rotation.y = t * 0.5;
    }
    const inst = particlesRef.current;
    if (inst) {
      for (let i = 0; i < 60; i++) {
        const angle = (i / 60) * Math.PI * 2;
        const speed = 0.8 + (i % 5) * 0.15;
        let radius = 4.5 - ((t * speed + i * 0.11) % 1) * 4.2;
        if (shieldActive && radius < 1.5) {
          // Blocked at the Sentinel Shield radius
          radius = 1.5 + ((i % 3) * 0.08);
        }
        dummy.position.set(
          Math.cos(angle) * radius,
          Math.sin(i * 1.7) * 0.9,
          Math.sin(angle) * radius
        );
        dummy.scale.setScalar(shieldActive && radius <= 1.7 ? 0.03 : 0.07);
        dummy.updateMatrix();
        inst.setMatrixAt(i, dummy.matrix);
      }
      inst.instanceMatrix.needsUpdate = true;
    }
  });

  return (
    <group>
      {/* Target Server Node */}
      <mesh>
        <sphereGeometry args={[0.55, 24, 24]} />
        <meshStandardMaterial
          color={shieldActive ? "#00f0ff" : "#ff2a55"}
          emissive={shieldActive ? "#00f0ff" : "#ff2a55"}
          emissiveIntensity={1.2}
        />
      </mesh>

      {/* Sentinel Shield */}
      <mesh ref={shieldRef}>
        <icosahedronGeometry args={[1, 1]} />
        <meshBasicMaterial
          color="#00f0ff"
          wireframe
          transparent
          opacity={shieldActive ? 0.7 : 0}
        />
      </mesh>

      {/* Red SYN Flood Particles */}
      <instancedMesh ref={particlesRef} args={[undefined, undefined, 60]}>
        <sphereGeometry args={[1, 8, 8]} />
        <meshBasicMaterial color="#ff2a55" toneMapped={false} />
      </instancedMesh>
    </group>
  );
}

export default function SynFloodShield3D({ progress }: { progress: number }) {
  const reducedMotion = useReducedMotion();
  const { ref, inView } = useInView();

  if (reducedMotion) {
    return (
      <div
        ref={ref}
        className="w-full h-full flex items-center justify-center font-mono text-xs text-[#00f0ff] border border-[#00f0ff]/20 rounded-xl"
      >
        {progress > 0.45
          ? "SENTINEL SHIELD ACTIVE — SYN FLOOD DROPPED"
          : "SYN FLOOD INBOUND — SERVER UNDER LOAD"}
      </div>
    );
  }

  return (
    <div ref={ref} className="w-full h-full">
      <Canvas
        dpr={[1, 2]}
        frameloop={inView ? "always" : "never"}
        camera={{ position: [0, 2.2, 6.2], fov: 45 }}
        gl={{ antialias: true, alpha: true, powerPreference: "high-performance" }}
      >
        <ambientLight intensity={0.5} />
        <pointLight position={[3, 4, 4]} intensity={1.4} color="#00f0ff" />
        <AttackScene progress={progress} />
      </Canvas>
    </div>
  );
}
