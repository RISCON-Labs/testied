// The fixed metal parts of the bench, computed; texture coordinates are in scene units. The page draws
// these at once, without a download. hardware.mjs writes the same shapes to the GLB that arrives with
// the scans.
export function hardwareShapes(THREE) {
  const W = 2.06, D = 0.3, FOIL_W = 1.34;
  const plate = (w, h, d, r) => {
    const s = new THREE.Shape();
    s.moveTo(r, 0); s.lineTo(w - r, 0); s.quadraticCurveTo(w, 0, w, r); s.lineTo(w, h - r); s.quadraticCurveTo(w, h, w - r, h);
    s.lineTo(r, h); s.quadraticCurveTo(0, h, 0, h - r); s.lineTo(0, r); s.quadraticCurveTo(0, 0, r, 0);
    return new THREE.ExtrudeGeometry(s, { depth: d, bevelEnabled: true, bevelSize: 0.008, bevelThickness: 0.008, bevelSegments: 2, bevelOffset: -0.008 });
  };
  // Round parts come with coordinates that run 0..1; stretch them to scene units.
  const scaled = (g, u, v) => { const a = g.attributes.uv; for (let i = 0; i < a.count; i++) a.setXY(i, a.getX(i) * u, a.getY(i) * v); return g; };

  const railLen = 4 * W + D * 0.4 + FOIL_W + 1.5;
  const railShape = new THREE.Shape();
  [[-0.42, 0], [0.42, 0], [0.42, 0.1], [0.25, 0.17], [0.235, 0.17], [0.235, 0.09], [-0.235, 0.09], [-0.235, 0.17], [-0.25, 0.17], [-0.42, 0.1]]
    .forEach(([a, b], i) => (i ? railShape.lineTo(a, b) : railShape.moveTo(a, b)));
  const rail = new THREE.ExtrudeGeometry(railShape, { depth: railLen, bevelEnabled: true, bevelSize: 0.01, bevelThickness: 0.012, bevelSegments: 2, bevelOffset: -0.01 });
  rail.rotateY(-Math.PI / 2);
  const gripShape = new THREE.Shape();
  for (let i = 0; i <= 96; i++) {
    const a = (i / 96) * Math.PI * 2;
    const r = 0.215 + (i % 4 < 2 ? 0.008 : -0.006);
    i ? gripShape.lineTo(Math.cos(a) * r, Math.sin(a) * r) : gripShape.moveTo(r, 0);
  }
  return {
    rail,
    stop: plate(0.13, 0.62, 0.46, 0.03),
    screw: scaled(new THREE.CylinderGeometry(0.045, 0.045, 0.02, 20), 0.28, 0.1),
    tab: plate(1.12, 0.36, 0.06, 0.03),
    grip: new THREE.ExtrudeGeometry(gripShape, { depth: 0.13, bevelEnabled: true, bevelSize: 0.012, bevelThickness: 0.02, bevelSegments: 3, bevelOffset: -0.012 }),
    dial: scaled(new THREE.CylinderGeometry(0.17, 0.18, 0.03, 48), 0.36, 0.36),
    mark: scaled(new THREE.BoxGeometry(0.018, 0.1, 0.012), 0.1, 0.1),
    leverPlate: plate(0.42, 0.24, 0.03, 0.12),
    leverArm: scaled(new THREE.CapsuleGeometry(0.035, 0.16, 6, 16), 0.22, 0.27),
    leverKnob: scaled(new THREE.SphereGeometry(0.075, 28, 20), 0.47, 0.24),
  };
}
