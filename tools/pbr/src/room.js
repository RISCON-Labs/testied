// The studio that lights the untextured bench, as a 64×32 panorama computed in place: the soft boxes of
// the painted studio in public/scripts/gl-kit.js, seen from the middle of the bench. No scene is drawn.
export const WIDTH = 64;
export const HEIGHT = 32;
// The boxes are brighter than white. The bytes hold radiance / PEAK, and the light intensity of the
// materials is multiplied by PEAK in return.
export const PEAK = 5.4;

const toLinear = (v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
const toSrgb = (v) => (v <= 0.0031308 ? v * 12.92 : 1.055 * v ** (1 / 2.4) - 0.055);
const WALL = [0x7d, 0x8a, 0x93].map((v) => toLinear(v / 255));
// width, height, centre x y z, radiance. Farthest first, so nearer boxes cover the ones behind them.
const BOXES = [
  [60, 30, 0, 4, 32, 1.25], // wide fill behind the viewer
  [2.4, 16, 7, 6, 23, 3], // two narrow strips in front of it
  [4, 16, -9, 6, 22, 4.2],
  [26, 8, 0, 9, -20, 1.5], // back
  [7, 18, 20, 6, 6, 3.1], // right side
  [4, 20, -21, 3, 4, 2.2], // left rim
  [22, 9, -10, 16, 9, 5.2], // ceiling soft box
  [34, 5, 0, -14, 12, 0.35], // bounce from below
].map(([w, h, x, y, z, v]) => {
  const d = Math.hypot(x, y, z);
  const c = [x / d, y / d, z / d];
  const flat = Math.hypot(c[0], c[2]);
  const right = [c[2] / flat, 0, -c[0] / flat];
  const up = [c[1] * right[2], c[2] * right[0] - c[0] * right[2], -c[1] * right[0]];
  return { c, right, up, w: w / 2 / d, h: h / 2 / d, rgb: [v, v, v * 1.02] };
});
const SOFT = (2 * Math.PI) / WIDTH; // edges fade over one pixel
const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const inside = (half, at) => Math.min(1, Math.max(0, (half - Math.abs(at)) / SOFT + 0.5));

// Radiance from a direction (unit vector).
export function radiance(dir) {
  const out = WALL.slice();
  for (const b of BOXES) {
    const k = dot(dir, b.c);
    if (k <= 0) continue;
    const cover = inside(b.w, dot(dir, b.right) / k) * inside(b.h, dot(dir, b.up) / k);
    for (let i = 0; i < 3; i++) out[i] += (b.rgb[i] - out[i]) * cover;
  }
  return out;
}
// sRGB bytes, RGBA, lowest row first: the layout three reads an equirectangular DataTexture in.
export function roomPixels() {
  const px = new Uint8Array(WIDTH * HEIGHT * 4);
  for (let y = 0, i = 0; y < HEIGHT; y++) {
    const lat = ((y + 0.5) / HEIGHT - 0.5) * Math.PI;
    for (let x = 0; x < WIDTH; x++, i += 4) {
      const lon = ((x + 0.5) / WIDTH - 0.5) * 2 * Math.PI;
      const rgb = radiance([Math.cos(lat) * Math.cos(lon), Math.sin(lat), Math.cos(lat) * Math.sin(lon)]);
      for (let k = 0; k < 3; k++) px[i + k] = Math.round(toSrgb(rgb[k] / PEAK) * 255);
      px[i + 3] = 255;
    }
  }
  return px;
}
