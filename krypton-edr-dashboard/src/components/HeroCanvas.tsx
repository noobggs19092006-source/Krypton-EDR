import React, { useEffect, useRef, Suspense } from 'react';
import * as THREE from 'three';

/**
 * HeroCanvas - 3D Pixel Art Animation System
 * 
 * Renders a fixed background WebGL canvas with cycling pixel-art threat scenarios.
 * Uses nearest-neighbor filtering for authentic pixel aesthetic.
 * 
 * Scenes cycle every 60s with 3s blend transitions.
 */

interface CanvasProps {
  canvasRef: React.RefObject<HTMLCanvasElement>;
}

// Pixel shader for authentic retro aesthetic
const pixelVertexShader = `
  void main() {
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;

const pixelFragmentShader = `
  uniform sampler2D tDiffuse;
  uniform vec2 pixelSize;
  varying vec2 vUv;
  
  void main() {
    vec2 pixelated = floor(vUv * pixelSize) / pixelSize;
    gl_FragColor = texture2D(tDiffuse, pixelated);
  }
`;

export const HeroCanvas: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const sceneRef = useRef<THREE.Scene | null>(null);
  const rendererRef = useRef<THREE.WebGLRenderer | null>(null);
  const sceneIndexRef = useRef(0);
  const transitionRef = useRef(0);

  useEffect(() => {
    if (!canvasRef.current) return;

    // Initialize Three.js scene
    const canvas = canvasRef.current;
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x0a0a0a);
    sceneRef.current = scene;

    // Renderer setup
    const renderer = new THREE.WebGLRenderer({ 
      canvas,
      antialias: false,
      alpha: false,
      precision: 'lowp'
    });
    
    renderer.setSize(window.innerWidth, window.innerHeight);
    renderer.setPixelRatio(1); // Pixel-perfect
    renderer.setClearColor(0x0a0a0a, 1);
    rendererRef.current = renderer;

    // Camera
    const camera = new THREE.PerspectiveCamera(
      75,
      window.innerWidth / window.innerHeight,
      0.1,
      1000
    );
    camera.position.z = 5;

    // Scene 1: Virus Chase
    const createVirusChaseScene = () => {
      const s = new THREE.Scene();
      s.background = new THREE.Color(0x0a0a0a);

      // Voxel virus (8x8x8 cubes) - red glitchy
      const virusGroup = new THREE.Group();
      for (let x = 0; x < 2; x++) {
        for (let y = 0; y < 2; y++) {
          for (let z = 0; z < 2; z++) {
            const cube = new THREE.Mesh(
              new THREE.BoxGeometry(0.4, 0.4, 0.4),
              new THREE.MeshBasicMaterial({ color: 0xff3355 })
            );
            cube.position.set(x * 0.5, y * 0.5, z * 0.5);
            virusGroup.add(cube);
          }
        }
      }
      virusGroup.position.set(-2, 0, 0);
      s.add(virusGroup);

      // Krypton hunter (cyan voxels)
      const hunterGroup = new THREE.Group();
      for (let i = 0; i < 4; i++) {
        const cube = new THREE.Mesh(
          new THREE.BoxGeometry(0.3, 0.3, 0.3),
          new THREE.MeshBasicMaterial({ color: 0x00ffea })
        );
        cube.position.x = i * 0.4;
        hunterGroup.add(cube);
      }
      hunterGroup.position.set(2, 0, 0);
      s.add(hunterGroup);

      return { scene: s, virus: virusGroup, hunter: hunterGroup };
    };

    // Scene 2: Corrupted File Scan
    const createFileScanScene = () => {
      const s = new THREE.Scene();
      s.background = new THREE.Color(0x0a0a0a);

      // Large file block (corrupted)
      const fileGeometry = new THREE.BoxGeometry(2, 2, 2);
      const corruptedMaterial = new THREE.MeshBasicMaterial({ color: 0xff3355 });
      const file = new THREE.Mesh(fileGeometry, corruptedMaterial);
      file.position.z = 0;
      s.add(file);

      // Scanner beam (cyan line)
      const scanGeometry = new THREE.BufferGeometry();
      scanGeometry.setAttribute(
        'position',
        new THREE.BufferAttribute(new Float32Array([-2, 2, 0, 2, 2, 0]), 3)
      );
      const scanMaterial = new THREE.LineBasicMaterial({ color: 0x00ffea, linewidth: 2 });
      const scanner = new THREE.Line(scanGeometry, scanMaterial);
      scanner.position.y = 1.5;
      s.add(scanner);

      return { scene: s, file, scanner };
    };

    // Scene 3: Network Beacon Hunt
    const createNetworkScene = () => {
      const s = new THREE.Scene();
      s.background = new THREE.Color(0x0a0a0a);

      // Simple wireframe globe representation
      const geometry = new THREE.IcosahedronGeometry(1.5, 2);
      const material = new THREE.LineBasicMaterial({ color: 0x666666 });
      const globe = new THREE.LineSegments(
        new THREE.EdgesGeometry(geometry),
        material
      );
      s.add(globe);

      // Red beacon (infected node)
      const beaconGeometry = new THREE.SphereGeometry(0.3, 8, 8);
      const beaconMaterial = new THREE.MeshBasicMaterial({ color: 0xff3355 });
      const beacon = new THREE.Mesh(beaconGeometry, beaconMaterial);
      beacon.position.set(1, 0.5, 0);
      s.add(beacon);

      // Cyan trace arc
      const arcGeometry = new THREE.BufferGeometry();
      const points = [];
      for (let i = 0; i <= 20; i++) {
        const angle = (i / 20) * Math.PI * 0.5;
        points.push(Math.cos(angle), Math.sin(angle), 0);
      }
      arcGeometry.setAttribute(
        'position',
        new THREE.BufferAttribute(new Float32Array(points), 3)
      );
      const arcMaterial = new THREE.LineBasicMaterial({ color: 0x00ffea });
      const arc = new THREE.Line(arcGeometry, arcMaterial);
      s.add(arc);

      return { scene: s, beacon, globe, arc };
    };

    // Scene 4: Ransomware Rollback
    const createRollbackScene = () => {
      const s = new THREE.Scene();
      s.background = new THREE.Color(0x0a0a0a);

      // Encryption wave (red voxels spreading)
      const waveGroup = new THREE.Group();
      for (let i = 0; i < 5; i++) {
        const cube = new THREE.Mesh(
          new THREE.BoxGeometry(0.3, 0.3, 0.3),
          new THREE.MeshBasicMaterial({ color: 0xff3355 })
        );
        cube.position.x = i * 0.5 - 1;
        waveGroup.add(cube);
      }
      s.add(waveGroup);

      // Krypton shield (green circle expanding)
      const shieldGeometry = new THREE.CircleGeometry(0.5, 16);
      const shieldMaterial = new THREE.MeshBasicMaterial({ 
        color: 0x00ff88,
        wireframe: true
      });
      const shield = new THREE.Mesh(shieldGeometry, shieldMaterial);
      s.add(shield);

      return { scene: s, wave: waveGroup, shield };
    };

    // Create all scenes
    const scenes = [
      createVirusChaseScene(),
      createFileScanScene(),
      createNetworkScene(),
      createRollbackScene()
    ];

    let lastSceneTime = Date.now();
    let currentSceneData = scenes[0];

    // Animation loop
    const animate = () => {
      requestAnimationFrame(animate);

      const now = Date.now();
      const elapsed = (now - lastSceneTime) / 1000;

      // Scene transition every 60s (3s blend)
      if (elapsed > 60) {
        sceneIndexRef.current = (sceneIndexRef.current + 1) % scenes.length;
        lastSceneTime = now;
        currentSceneData = scenes[sceneIndexRef.current];
      }

      // Animate current scene objects
      const transitionProgress = Math.min(elapsed, 60) / 60;

      scenes.forEach((sceneData, idx) => {
        if ('virus' in sceneData && sceneData.virus) {
          sceneData.virus.rotation.x += 0.01;
          sceneData.virus.position.x = -2 + Math.sin(now / 1000) * 0.5;
        }
        if ('hunter' in sceneData && sceneData.hunter) {
          sceneData.hunter.position.x = 2 - (transitionProgress % 1) * 4;
        }
        if ('file' in sceneData && sceneData.file) {
          sceneData.file.rotation.x += 0.005;
          sceneData.file.rotation.y += 0.005;
        }
        if ('scanner' in sceneData && sceneData.scanner) {
          sceneData.scanner.position.y = 1.5 - (transitionProgress % 1) * 3;
        }
        if ('beacon' in sceneData && sceneData.beacon) {
          sceneData.beacon.scale.set(
            1 + Math.sin(now / 300) * 0.2,
            1 + Math.sin(now / 300) * 0.2,
            1 + Math.sin(now / 300) * 0.2
          );
        }
        if ('shield' in sceneData && sceneData.shield) {
          sceneData.shield.scale.set(
            0.5 + (transitionProgress % 1) * 2,
            0.5 + (transitionProgress % 1) * 2,
            1
          );
        }
      });

      // Render active scene
      renderer.render(currentSceneData.scene, camera);
    };

    animate();

    // Handle window resize
    const handleResize = () => {
      const width = window.innerWidth;
      const height = window.innerHeight;
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
      renderer.setSize(width, height);
    };

    window.addEventListener('resize', handleResize);

    // Cleanup
    return () => {
      window.removeEventListener('resize', handleResize);
      renderer.dispose();
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      style={{
        position: 'fixed',
        top: 0,
        left: 0,
        width: '100%',
        height: '100%',
        pointerEvents: 'none',
        opacity: 0.15,
        zIndex: 0
      }}
    />
  );
};

export default HeroCanvas;
