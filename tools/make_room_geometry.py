#!/usr/bin/env python3
"""Precompute walkable-room geometry for a World Labs Gaussian-splat room.

The browser shows each room as a Spark SplatMesh rotated 180 degrees about X
(`room.quaternion.set(1,0,0,0)`), so a raw splat point (x, y, z) is displayed
at (x, -y, -z).  The camera eye starts at the display origin, the centre of the
generated panorama.  Everything this tool writes is in that display frame
(+Y up, scene units; multiply by units_to_m for metres).

Instead of shipping the multi-MB collider mesh to the browser, this tool:

  1. finds the frame of the collider GLB empirically: it compares the splat
     point cloud (SPZ positions) with the mesh surface under every axis flip /
     180-degree turn (median nearest-neighbour distance, lowest wins);
  2. measures the floor height (dominant height of upward-facing triangles
     below the eye), cross-checks it against World Labs' ground_plane_offset
     and the splat floor, and picks the metric_scale_factor interpretation
     (multiply or divide) that gives a plausible eye height;
  3. builds a walkable occupancy grid on the XZ plane.  The rule is the same
     for both representations: looking down from 0.1 m above the eye, the
     first surface must be within --floor-tol-m of the floor.
       * mesh rule: downward rays (sub x sub per cell) against the collider;
       * splat rule: the opaque splats in the column above the cell (a cell is
         blocked by >= 2 splats between floor+tol and eye+0.1 m, or by one
         such splat with another obstacle splat in a neighbouring cell; it is
         floor if a floor-height splat lies in it or a neighbour, or if the
         mesh rule found floor there).
     World Labs collider meshes are a single continuous sheet: behind every
     occluder (bed, carts) the sheet is stretched from the object's top edge to
     the floor or wall, and open floor comes out 0.3-0.9 m too high in places,
     so the mesh rule blocks floor the viewer can plainly see.  The splats are
     what the viewer sees, so --occupancy splat (default) is written; the mesh
     rule is kept as a diagnostic (--occupancy mesh to use it).
     Erosion by the body radius: for the splat rule a free cell is kept when
     its centre is >= --body-m from every obstacle splat (exact XZ distance,
     so obstacles are not inflated to whole cells and the result does not
     depend on where the grid origin falls) and from the edge of the nearest
     cell without floor; for the mesh rule the cell distance transform is
     used.  Only the 4-connected component of the eye's floor cell is kept;
  4. anchors record pins: a ray from the eye along the panorama direction of
     (u, v), first hit on the mesh, cross-checked against the rendered
     (median) depth of the splats along the same ray.  If the two disagree the
     splat point is used (the collider smooths small objects such as carts).
     If the centre ray grazes the edge of a nearer object that fills part of
     the +-1.5 degree window under the pin icon (thin bed rails), the pin is
     anchored at that object's depth on the same ray, so it keeps its screen
     position from the start view and stays on the object when walking.  The
     report says which source each pin used.

Panorama convention (same as the browser):
  lon = (u - 0.5) * 2*pi ;  lat = (0.5 - v) * pi
  dir = (sin(lon) cos(lat), sin(lat), -cos(lon) cos(lat))
With --pano the convention is verified: splat centres are projected into the
panorama and their colours correlated with the panorama pixels, for this
convention and for mirrored / rotated alternatives.

Grid encoding: cell (row r, col c) covers
  x in [x0 + c*cell, x0 + (c+1)*cell),  z in [z0 + r*cell, z0 + (r+1)*cell)
(x0/z0 are the outer corner of cell (0,0), not its centre).  Bit index
r*w + c, packed LSB-first within each byte (byte = idx >> 3, bit = idx & 7),
1 = walkable, base64.

Run (inputs are data; run Python with -I):
  uv run --python 3.11 --with trimesh --with numpy --with scipy --with rtree \\
      --with pillow --with embreex python -I tools/make_room_geometry.py \\
      --spz public/scene/ward-room-100k.spz --glb ward-collider.glb \\
      --metric-scale 0.6881027 --ground-offset 1.5960059 --pano pano.png \\
      --pin ward-1:0.406:0.68 --pin ward-2:0.103:0.56 --start 0.45,0.6 \\
      --out public/scene/ward.geometry.json --png ward-grid.png --report ward.report.json

Runs that produced public/scene/*.geometry.json (2026-11-09; the GLB / panorama inputs are the World
Labs downloads for each world, kept outside the site):
  ward (world 46dacf8d-e7a5-4536-acf5-f0daa2d5bf66):
    --spz public/scene/ward-room-100k.spz --glb ward-collider.glb --pano ward-pano.png
    --metric-scale 0.6881027 --ground-offset 1.5960059
    --pin ward-1:0.406:0.68 --pin ward-2:0.103:0.56 --pin ward-3:0.531:0.61 --start 0.45,0.6
  delivery (world 7171bdee-23dc-4626-81c2-72d35e25e866):
    --spz public/scene/delivery-room-100k.spz --glb delivery-collider.glb --pano delivery-pano.png
    --metric-scale 1.8446617 --ground-offset 1.4837149
    --pin monitor:0.622:0.569 --pin bed:0.5171:0.5896 --pin door:0.233:0.535 --start 0.56,0.58
"""
import argparse
import base64
import gzip
import json
import math
import struct
import sys

import numpy as np
import trimesh
from scipy import ndimage
from scipy.spatial import cKDTree

DISPLAY = np.diag([1.0, -1.0, -1.0])  # raw splat -> display (180 deg about X)
SH_C0 = 0.28209479177387814

# Candidate maps from GLB vertex coordinates to raw splat coordinates.
CANDIDATES = [
    ("identity", np.diag([1.0, 1.0, 1.0])),
    ("rot180X (x,-y,-z)", np.diag([1.0, -1.0, -1.0])),
    ("rot180Y (-x,y,-z)", np.diag([-1.0, 1.0, -1.0])),
    ("rot180Z (-x,-y,z)", np.diag([-1.0, -1.0, 1.0])),
    ("mirrorX (-x,y,z)", np.diag([-1.0, 1.0, 1.0])),
    ("mirrorY (x,-y,z)", np.diag([1.0, -1.0, 1.0])),
    ("mirrorZ (x,y,-z)", np.diag([1.0, 1.0, -1.0])),
    ("negate (-x,-y,-z)", np.diag([-1.0, -1.0, -1.0])),
]


def log(*a):
    print(*a, file=sys.stderr)


# ---------------------------------------------------------------- inputs

def read_spz(path):
    """All per-splat attributes we need, raw splat frame."""
    raw = gzip.open(path, "rb").read()
    if len(raw) < 16:
        raise ValueError("SPZ too short")
    magic, version, n, sh_degree, frac_bits, flags, _ = struct.unpack("<IIIBBBB", raw[:16])
    if magic != 0x5053474E:
        raise ValueError(f"bad SPZ magic {magic:#x}")
    if version not in (1, 2, 3):
        raise ValueError(f"unsupported SPZ version {version}")
    sh_coeffs = {0: 0, 1: 3, 2: 8, 3: 15}[sh_degree]
    rot_bytes = 4 if version >= 3 else 3
    pos_bytes = 6 if version == 1 else 9
    expect = 16 + n * (pos_bytes + 1 + 3 + 3 + rot_bytes + sh_coeffs * 3)
    if len(raw) != expect:
        raise ValueError(f"SPZ size {len(raw)} != expected {expect}")
    off = 16
    if version == 1:
        xyz = np.frombuffer(raw, dtype="<f2", count=n * 3, offset=off).astype(np.float64).reshape(n, 3)
    else:
        b = np.frombuffer(raw, dtype=np.uint8, count=n * 9, offset=off).reshape(n, 3, 3).astype(np.int32)
        v = b[..., 0] | (b[..., 1] << 8) | (b[..., 2] << 16)
        v = np.where(v & 0x800000, v - (1 << 24), v)
        xyz = v.astype(np.float64) / float(1 << frac_bits)
    off += n * pos_bytes
    alpha = np.frombuffer(raw, dtype=np.uint8, count=n, offset=off).astype(np.float64) / 255.0
    off += n
    col = np.frombuffer(raw, dtype=np.uint8, count=n * 3, offset=off).reshape(n, 3).astype(np.float64)
    off += n * 3
    rgb = np.clip(0.5 + SH_C0 * ((col / 255.0 - 0.5) / 0.15), 0.0, 1.0)
    sc = np.frombuffer(raw, dtype=np.uint8, count=n * 3, offset=off).reshape(n, 3).astype(np.float64)
    off += n * 3
    scale = np.exp(sc / 16.0 - 10.0)
    rb = np.frombuffer(raw, dtype=np.uint8, count=n * rot_bytes, offset=off).reshape(n, rot_bytes)
    if rot_bytes == 3:
        q = rb.astype(np.float64) / 127.5 - 1.0
        w = np.sqrt(np.clip(1.0 - (q ** 2).sum(1), 0.0, 1.0))
        quat = np.column_stack([q, w])  # x, y, z, w
    else:
        # v3 packs rotations as "smallest three"; only the pin depth cross-check uses them, so fall back to
        # isotropic splats (geometric-mean radius) rather than decode a layout this tool has not been tested on.
        log("note: SPZ v3 rotations not decoded; splats treated as isotropic for the pin depth check")
        quat = np.tile([0.0, 0.0, 0.0, 1.0], (n, 1))
        scale = np.repeat(np.exp(np.log(scale).mean(1, keepdims=True)), 3, axis=1)
    quat /= np.linalg.norm(quat, axis=1, keepdims=True) + 1e-12
    header = {"version": int(version), "numPoints": int(n), "shDegree": int(sh_degree),
              "fractionalBits": int(frac_bits), "flags": int(flags), "bytes": len(raw)}
    return {"xyz": xyz, "alpha": alpha, "rgb": rgb, "scale": scale, "quat": quat, "header": header}


def load_glb(path):
    scene = trimesh.load(path, force="scene")
    mesh = scene.to_geometry() if hasattr(scene, "to_geometry") else scene.dump(concatenate=True)
    if not isinstance(mesh, trimesh.Trimesh) or len(mesh.faces) == 0:
        raise ValueError("GLB has no triangle geometry")
    node_tf = [np.asarray(scene.graph[name][0]) for name in scene.graph.nodes_geometry]
    return mesh, node_tf


def pano_dir(u, v):
    lon = (u - 0.5) * 2.0 * math.pi
    lat = (0.5 - v) * math.pi
    return np.array([math.sin(lon) * math.cos(lat), math.sin(lat), -math.cos(lon) * math.cos(lat)])


def dir_to_uv(d):
    d = np.asarray(d, float)
    d = d / np.linalg.norm(d, axis=-1, keepdims=True)
    lat = np.arcsin(np.clip(d[..., 1], -1, 1))
    lon = np.arctan2(d[..., 0], -d[..., 2])
    return lon / (2 * math.pi) + 0.5, 0.5 - lat / math.pi


# ---------------------------------------------------------------- ray casting

class Caster:
    def __init__(self, mesh):
        try:
            from trimesh.ray.ray_pyembree import RayMeshIntersector
            self.ix = RayMeshIntersector(mesh)
            self.engine = "embree"
        except Exception:  # pragma: no cover - fallback
            self.ix = trimesh.ray.ray_triangle.RayMeshIntersector(mesh)
            self.engine = "triangle"
        self.mesh = mesh

    def first_hit(self, origins, dirs, chunk=200000):
        """Distance, point and triangle of the first hit per ray (inf / nan / -1 where none)."""
        origins = np.asarray(origins, float)
        dirs = np.asarray(dirs, float)
        n = len(origins)
        dist = np.full(n, np.inf)
        pts = np.full((n, 3), np.nan)
        tri = np.full(n, -1, dtype=np.int64)
        for s in range(0, n, chunk):
            o, d = origins[s:s + chunk], dirs[s:s + chunk]
            loc, ray_idx, tri_idx = self.ix.intersects_location(o, d, multiple_hits=False)
            if len(ray_idx):
                t = np.einsum("ij,ij->i", loc - o[ray_idx], d[ray_idx])
                gi = ray_idx + s
                for k in np.argsort(-t):
                    if t[k] < dist[gi[k]]:
                        dist[gi[k]] = t[k]
                        pts[gi[k]] = loc[k]
                        tri[gi[k]] = tri_idx[k]
        return dist, pts, tri


class SplatRay:
    """Median (50 % transmittance) depth of the splats along a ray from the eye, display frame."""

    def __init__(self, spz, min_alpha=0.02):
        keep = spz["alpha"] > min_alpha
        mu = spz["xyz"][keep] @ DISPLAY.T
        q = spz["quat"][keep]
        x, y, z, w = q[:, 0], q[:, 1], q[:, 2], q[:, 3]
        R = np.empty((len(q), 3, 3))
        R[:, 0, 0] = 1 - 2 * (y * y + z * z); R[:, 0, 1] = 2 * (x * y - w * z); R[:, 0, 2] = 2 * (x * z + w * y)
        R[:, 1, 0] = 2 * (x * y + w * z); R[:, 1, 1] = 1 - 2 * (x * x + z * z); R[:, 1, 2] = 2 * (y * z - w * x)
        R[:, 2, 0] = 2 * (x * z - w * y); R[:, 2, 1] = 2 * (y * z + w * x); R[:, 2, 2] = 1 - 2 * (x * x + y * y)
        R = DISPLAY[None] @ R  # rotate the covariance into the display frame
        inv_s2 = 1.0 / np.maximum(spz["scale"][keep], 1e-6) ** 2
        S = np.einsum("nij,nj,nkj->nik", R, inv_s2, R)   # inverse covariance, display frame
        self.S6 = np.stack([S[:, 0, 0], S[:, 1, 1], S[:, 2, 2], 2 * S[:, 0, 1], 2 * S[:, 0, 2], 2 * S[:, 1, 2]], 1)
        self.Smu = np.einsum("nij,nj->ni", S, mu)
        self.c = np.einsum("ni,ni->n", mu, self.Smu)
        self.alpha = spz["alpha"][keep]

    def profile(self, d, near=0.05):
        """Splats met by the ray, sorted by depth: (t, effective alpha)."""
        d = np.asarray(d, float) / np.linalg.norm(d)
        q = np.array([d[0] * d[0], d[1] * d[1], d[2] * d[2], d[0] * d[1], d[0] * d[2], d[1] * d[2]])
        a = self.S6 @ q
        b = self.Smu @ d
        t = b / a
        m = self.c - b * b / a
        ok = (m < 9.0) & (t > near)
        t, ae = t[ok], np.clip(self.alpha[ok] * np.exp(-0.5 * m[ok]), 0, 0.99)
        order = np.argsort(t)
        return t[order], ae[order]

    def depth(self, d, level=0.5):
        """Depth where the accumulated opacity first reaches `level` (0.5 = median depth)."""
        t, ae = self.profile(d)
        if len(t) == 0:
            return None
        T = np.cumprod(1.0 - ae)
        k = int(np.searchsorted(-T, -(1.0 - level)))
        return {"t": float(t[k]) if k < len(t) else None, "opacity": float(1 - T[-1])}


# ---------------------------------------------------------------- steps

def step_frame(xyz, alpha, mesh, seed=0):
    rng = np.random.default_rng(seed)
    sel = np.where(alpha > 0.5)[0]
    if len(sel) < 1000:
        sel = np.arange(len(xyz))
    sel = rng.choice(sel, min(30000, len(sel)), replace=False)
    pts = xyz[sel]
    surf, _ = trimesh.sample.sample_surface(mesh, 400000, seed=seed + 1)
    results = []
    for name, R in CANDIDATES:
        d, _ = cKDTree(surf @ R.T).query(pts)
        results.append({"name": name, "R": R, "median": float(np.median(d)), "p90": float(np.percentile(d, 90))})
    results.sort(key=lambda r: r["median"])
    return results[0], results[1], results


def step_floor(mesh_d, spz_d_y, spz_alpha, metric_scale, ground_offset):
    n = mesh_d.face_normals
    c = mesh_d.triangles_center
    a = mesh_d.area_faces
    up = (n[:, 1] > math.cos(math.radians(15))) & (c[:, 1] < 0)
    if not up.any():
        raise ValueError("no upward-facing triangles below the eye")
    ys, ws = c[up, 1], a[up]

    def mode(vals, wts, bw=0.005):
        lo, hi = vals.min(), vals.max()
        nb = max(1, int(math.ceil((hi - lo) / bw)) + 1)
        hist, edges = np.histogram(vals, bins=nb, range=(lo, lo + nb * bw), weights=wts)
        hist = np.convolve(hist, np.ones(3) / 3, mode="same")
        k = int(np.argmax(hist))
        peak = 0.5 * (edges[k] + edges[k + 1])
        near = np.abs(vals - peak) < 0.03
        order = np.argsort(vals[near])
        cw = np.cumsum(wts[near][order])
        return float(vals[near][order][np.searchsorted(cw, cw[-1] / 2)])

    floor_y = mode(ys, ws)
    frac = float(ws[np.abs(ys - floor_y) < 0.03].sum() / ws.sum())
    below = (spz_d_y < 0) & (spz_alpha > 0.5)
    splat_floor = mode(spz_d_y[below], np.ones(below.sum()))
    eye_units = -floor_y
    interp = {"multiply": eye_units * metric_scale, "divide": eye_units / metric_scale}
    plausible = sorted(k for k, v in interp.items() if 1.2 <= v <= 1.7)
    mode_name = plausible[0] if len(plausible) == 1 else min(interp, key=lambda k: abs(interp[k] - 1.45))
    units_to_m = metric_scale if mode_name == "multiply" else 1.0 / metric_scale
    meta_floor = -ground_offset / units_to_m if ground_offset is not None else None
    return {
        "floor_y": floor_y, "floor_area_frac_of_upward": frac, "splat_floor_y": splat_floor,
        "meta_floor_y": meta_floor, "interp_eye_height_m": interp, "plausible": plausible, "mode": mode_name,
        "units_to_m": units_to_m, "eye_height_m": eye_units * units_to_m,
        "meta_vs_mesh_mm": None if meta_floor is None else (meta_floor - floor_y) * units_to_m * 1000,
        "splat_vs_mesh_mm": (splat_floor - floor_y) * units_to_m * 1000,
    }


def grid_frame(mesh_d, cell):
    bmin, bmax = mesh_d.bounds
    # x0 / z0 / cell are written rounded to 4 decimals; compute the grid with exactly those values so the
    # browser's floor((x - x0) / cell) lands on the same cells this tool classified.
    x0 = round(math.floor(bmin[0] / cell) * cell - cell, 4)
    z0 = round(math.floor(bmin[2] / cell) * cell - cell, 4)
    w = int(math.ceil((bmax[0] + cell - x0) / cell))
    h = int(math.ceil((bmax[2] + cell - z0) / cell))
    return x0, z0, w, h


def mesh_rule(caster, x0, z0, w, h, cell, floor_y, tol, y_start, sub):
    offs = (np.arange(sub) + 0.5) / sub
    cx = x0 + (np.arange(w)[:, None] + offs[None, :]).ravel() * cell
    cz = z0 + (np.arange(h)[:, None] + offs[None, :]).ravel() * cell
    gz, gx = np.meshgrid(cz, cx, indexing="ij")
    orig = np.stack([gx.ravel(), np.full(gx.size, y_start), gz.ravel()], 1)
    dirs = np.tile([0.0, -1.0, 0.0], (len(orig), 1))
    dist, _, _ = caster.first_hit(orig, dirs)
    hit_y = np.where(np.isfinite(dist), y_start - dist, np.nan).reshape(h * sub, w * sub)
    ok = np.isfinite(hit_y) & (np.abs(hit_y - floor_y) <= tol)
    free = ok.reshape(h, sub, w, sub).all(axis=(1, 3))      # every sample must reach the floor
    floor_any = ok.reshape(h, sub, w, sub).any(axis=(1, 3))  # some sample reaches the floor
    nohit = (~np.isfinite(hit_y)).reshape(h, sub, w, sub).all(axis=(1, 3))
    return free, floor_any, nohit


def splat_rule(P, alpha, x0, z0, w, h, cell, floor_y, tol, y_top, min_alpha, mesh_floor):
    sel = alpha > min_alpha
    P = P[sel]
    c = np.floor((P[:, 0] - x0) / cell).astype(np.int64)
    r = np.floor((P[:, 2] - z0) / cell).astype(np.int64)
    inside = (c >= 0) & (c < w) & (r >= 0) & (r < h)
    P, c, r = P[inside], c[inside], r[inside]
    obst_band = (P[:, 1] > floor_y + tol) & (P[:, 1] <= y_top)
    floor_band = np.abs(P[:, 1] - floor_y) <= tol
    nob = np.zeros((h, w), np.int64)
    np.add.at(nob, (r[obst_band], c[obst_band]), 1)
    nfl = np.zeros((h, w), np.int64)
    np.add.at(nfl, (r[floor_band], c[floor_band]), 1)
    occ1 = nob >= 1
    neigh = ndimage.convolve(occ1.astype(np.int64), np.ones((3, 3), np.int64), mode="constant")
    obstacle = (nob >= 2) | (occ1 & (neigh >= 2))  # drop isolated single floaters
    floor_ev = ndimage.binary_dilation(nfl >= 1, structure=np.ones((3, 3), bool)) | mesh_floor
    free = floor_ev & ~obstacle
    # obstacle splats (XZ) that survived the floater rule: used for exact clearance distances
    keep = obst_band & obstacle[r, c]
    obst_xz = P[keep][:, [0, 2]]
    return free, obstacle, floor_ev, nob, nfl, obst_xz


def splat_clearance(free, floor_ev, obst_xz, x0, z0, w, h, cell, body):
    """Free cells whose centre is >= body from every obstacle splat (exact XZ distance, so obstacles are not
    inflated to whole cells) and >= body from the edge of the nearest cell without floor evidence."""
    cx = x0 + (np.arange(w) + 0.5) * cell
    cz = z0 + (np.arange(h) + 0.5) * cell
    gz, gx = np.meshgrid(cz, cx, indexing="ij")
    if len(obst_xz):
        d_obs = cKDTree(obst_xz).query(np.column_stack([gx.ravel(), gz.ravel()]))[0].reshape(h, w)
    else:
        d_obs = np.full((h, w), np.inf)
    fl = floor_ev.copy()
    fl[0, :] = fl[-1, :] = fl[:, 0] = fl[:, -1] = False
    d_edge = (ndimage.distance_transform_edt(fl) - 0.5) * cell
    clear = np.minimum(d_obs, d_edge)
    return free & (clear >= body), clear


def erode_and_pick(free, cell, body, x0, z0, cell_m, eroded=None):
    free = free.copy()
    free[0, :] = free[-1, :] = free[:, 0] = free[:, -1] = False
    if eroded is None:
        edt = ndimage.distance_transform_edt(free)
        eroded = free & ((edt - 0.5) * cell >= body)
    else:
        eroded = eroded & free
    lab, nlab = ndimage.label(eroded, structure=[[0, 1, 0], [1, 1, 1], [0, 1, 0]])
    ec, er = int(math.floor((0 - x0) / cell)), int(math.floor((0 - z0) / cell))
    info = {"row": er, "col": ec, "free_before_erosion": bool(free[er, ec]), "walkable": bool(eroded[er, ec])}
    if nlab == 0:
        raise ValueError("no walkable cells at all")
    if eroded[er, ec]:
        keep = lab[er, ec]
        info["note"] = "eye floor cell is walkable"
    else:
        rr, cc = np.nonzero(eroded)
        d2 = (rr - er) ** 2 + (cc - ec) ** 2
        j = int(np.argmin(d2))
        keep = lab[rr[j], cc[j]]
        info["note"] = (f"eye floor cell is blocked after erosion; kept the component of the nearest walkable cell "
                        f"(row {rr[j]}, col {cc[j]}, {math.sqrt(d2[j]) * cell_m:.2f} m away)")
        info["nearest"] = {"row": int(rr[j]), "col": int(cc[j]), "dist_m": float(math.sqrt(d2[j]) * cell_m)}
    walk = lab == keep
    sizes = sorted((int(s) for s in ndimage.sum(eroded, lab, range(1, nlab + 1))), reverse=True)
    return walk, eroded, info, sizes


def foreground_under_pin(sray, u, v, t_centre, win_deg=1.5, steps=13, contact=0.05, nearer=0.75, cover=0.08):
    """Is the pin drawn over the edge of a nearer object?

    A pin icon covers roughly +-1 degree of view.  If the centre ray grazes a nearer object (it accumulates
    >= `contact` opacity at a depth < `nearer` * t_centre) and that object fills >= `cover` of a
    +-`win_deg` window of rays around the pin, the pin labels the foreground object: return its depth
    (median over the window rays that hit it).  Otherwise None.
    """
    t, ae = sray.profile(pano_dir(u, v))
    if len(t) == 0 or t_centre is None:
        return None
    fg = t < nearer * t_centre
    if not fg.any() or 1 - np.prod(1 - ae[fg]) < contact:
        return None
    t_contact = float(np.average(t[fg], weights=ae[fg]))
    offs = np.linspace(-win_deg, win_deg, steps)
    depths = []
    for dy in offs:
        for dx in offs:
            r = sray.depth(pano_dir(u + dx / 360.0, v + dy / 180.0))
            depths.append(r["t"] if r and r["t"] is not None else np.inf)
    depths = np.array(depths)
    near_hits = depths[np.abs(depths - t_contact) <= 0.15 * t_contact]
    frac = len(near_hits) / len(depths)
    if frac < cover:
        return {"snap": False, "t_contact": t_contact, "cover": frac}
    return {"snap": True, "t": float(np.median(near_hits)), "t_contact": t_contact, "cover": frac}


def step_pins(caster, sray, pins, floor_y, u2m, agree_m=0.10, agree_frac=0.05):
    out = []
    for pid, u, v in pins:
        d = pano_dir(u, v)
        dist, pts, tri = caster.first_hit(np.zeros((1, 3)), d[None, :])
        sd = sray.depth(d)
        rec = {"id": pid, "u": u, "v": v, "dir": d}
        tm = float(dist[0]) if np.isfinite(dist[0]) else None
        ts = sd["t"] if sd else None
        rec["mesh_dist_m"] = tm * u2m if tm is not None else None
        rec["splat_dist_m"] = ts * u2m if ts is not None else None
        rec["splat_opacity"] = sd["opacity"] if sd else None
        if tm is not None and ts is not None:
            agree = abs(tm - ts) * u2m <= max(agree_m, agree_frac * ts * u2m)
        else:
            agree = False
        if tm is not None and (agree or ts is None):
            rec["source"] = "mesh" + (" (splat depth agrees)" if agree else " (no splat depth)")
            t = tm
            rec["normal"] = caster.mesh.face_normals[tri[0]].tolist()
        elif ts is not None:
            rec["source"] = "splat median depth (mesh first hit disagrees)" if tm is not None else "splat (no mesh hit)"
            t = ts
        else:
            rec.update({"hit": None, "dist": None, "source": "none"})
            out.append(rec)
            continue
        fg = foreground_under_pin(sray, u, v, t)
        rec["foreground_check"] = fg
        if fg and fg.get("snap"):
            rec["source"] = (f"foreground snap: the pin sits on the edge of a nearer object "
                             f"({fg['cover']:.0%} of the +-1.5 deg window at {fg['t'] * u2m:.2f} m); "
                             f"the centre ray itself reaches {t * u2m:.2f} m ({rec['source']})")
            rec["unsnapped_dist_m"] = t * u2m
            t = fg["t"]
        p = d * t
        # neighbourhood stability (mesh): rays +-0.4 deg
        du, dv = 0.4 / 360.0, 0.4 / 180.0
        nd = np.array([pano_dir(u + a * du, v + b * dv) for a in (-1, 0, 1) for b in (-1, 0, 1) if (a, b) != (0, 0)])
        ndist, _, _ = caster.first_hit(np.zeros((len(nd), 3)), nd)
        rec.update({
            "hit": p, "dist": t, "dist_m": t * u2m, "height_m": (p[1] - floor_y) * u2m,
            "horiz_m": math.hypot(p[0], p[2]) * u2m,
            "mesh_neighbour_dist_m": [round(float(x) * u2m, 3) if np.isfinite(x) else None for x in ndist],
        })
        out.append(rec)
    return out


def step_pano_check(pano_path, P, rgb, alpha, caster, n=40000, seed=0):
    """Correlate splat colours with panorama pixels under the browser convention and alternatives."""
    from PIL import Image, ImageFilter
    im = Image.open(pano_path).convert("RGB")
    im = im.resize((1024, 512), Image.LANCZOS).filter(ImageFilter.GaussianBlur(1.0))
    A = np.asarray(im, np.float64) / 255.0
    rng = np.random.default_rng(seed)
    idx = np.where(alpha > 0.5)[0]
    idx = rng.choice(idx, min(n, len(idx)), replace=False)
    p = P[idx]
    r = np.linalg.norm(p, axis=1)
    d = p / r[:, None]
    dist, _, _ = caster.first_hit(np.zeros_like(d), d)
    vis = np.isfinite(dist) & (dist >= r - np.maximum(0.03, 0.03 * r))
    u, v = dir_to_uv(d)
    lum_s = rgb[idx].mean(1)
    variants = {
        "browser": (u, v), "mirror u": (1 - u, v), "u+0.25": (u + 0.25, v), "u-0.25": (u - 0.25, v),
        "u+0.5": (u + 0.5, v), "flip v": (u, 1 - v),
    }
    res = {}
    for name, (uu, vv) in variants.items():
        px = (np.mod(uu, 1.0) * 1024).astype(int).clip(0, 1023)
        py = (np.clip(vv, 0, 0.9999) * 512).astype(int)
        lum_p = A[py, px].mean(1)
        res[name] = {"r_all": float(np.corrcoef(lum_s, lum_p)[0, 1]),
                     "r_visible": float(np.corrcoef(lum_s[vis], lum_p[vis])[0, 1])}
    res["n"] = int(len(idx))
    res["n_visible"] = int(vis.sum())
    return res


# ---------------------------------------------------------------- drawing

def draw_png(path, G, spz_d, pins, floor_y, u2m, eye_h, title, ymax_m=1.5):
    from PIL import Image, ImageDraw
    s = 8
    h, w = G["h"], G["w"]
    cell = G["cell"]
    # panel A: categories (final rule)
    px = np.zeros((h, w, 3), np.uint8)
    px[:] = (40, 40, 48)                                  # no floor evidence
    px[G["obstacle"]] = (150, 150, 160)                    # obstacle
    px[G["free"]] = (205, 215, 225)                        # floor, within body radius of an obstacle
    px[G["eroded"] & ~G["walk"]] = (235, 200, 140)         # walkable but disconnected from the eye
    px[G["walk"]] = (120, 200, 130)                        # walkable component
    A = Image.fromarray(np.kron(px, np.ones((s, s, 1), np.uint8)))
    # panel B: mesh rule (diagnostic)
    pm = np.zeros((h, w, 3), np.uint8)
    pm[:] = (40, 40, 48)
    pm[~G["mesh_nohit"]] = (150, 150, 160)
    pm[G["mesh_free"]] = (205, 215, 225)
    pm[G["mesh_walk"]] = (120, 200, 130)
    B = Image.fromarray(np.kron(pm, np.ones((s, s, 1), np.uint8)))
    # panel C: top-down splat render (ceiling cut) with the walkable outline
    C = Image.new("RGB", (w * s, h * s), (0, 0, 0))
    dc = ImageDraw.Draw(C)
    P, rgb, sc, al = spz_d["P"], spz_d["rgb"], spz_d["scale"], spz_d["alpha"]
    hm = (P[:, 1] - floor_y) * u2m
    k = (al > 0.3) & (hm < ymax_m)
    order = np.argsort(hm[k])
    Pk, ck, sk = P[k][order], rgb[k][order], np.sort(sc[k][order], axis=1)[:, 1]
    for p, c_, r_ in zip(Pk, ck, sk):
        X = (p[0] - G["x0"]) / cell * s
        Z = (p[2] - G["z0"]) / cell * s
        rr = float(np.clip(r_ / cell * s, 0.7, 5))
        dc.ellipse([X - rr, Z - rr, X + rr, Z + rr], fill=tuple(int(255 * t) for t in c_))
    walk = G["walk"]
    for r in range(h):
        for c in range(w):
            if not walk[r, c]:
                continue
            X0, Z0 = c * s, r * s
            if c + 1 >= w or not walk[r, c + 1]:
                dc.line([(X0 + s, Z0), (X0 + s, Z0 + s)], fill=(0, 255, 0), width=2)
            if c == 0 or not walk[r, c - 1]:
                dc.line([(X0, Z0), (X0, Z0 + s)], fill=(0, 255, 0), width=2)
            if r + 1 >= h or not walk[r + 1, c]:
                dc.line([(X0, Z0 + s), (X0 + s, Z0 + s)], fill=(0, 255, 0), width=2)
            if r == 0 or not walk[r - 1, c]:
                dc.line([(X0, Z0), (X0 + s, Z0)], fill=(0, 255, 0), width=2)
    gap = 12
    img = Image.new("RGB", (3 * w * s + 2 * gap, h * s + 50), (255, 255, 255))
    img.paste(A, (0, 50))
    img.paste(C, (w * s + gap, 50))
    img.paste(B, (2 * (w * s + gap), 50))
    d = ImageDraw.Draw(img)

    def to_px(x, z, panel):
        return (panel * (w * s + gap) + (x - G["x0"]) / cell * s, 50 + (z - G["z0"]) / cell * s)

    m = 1.0 / u2m
    for panel in range(3):
        xm = math.ceil(G["x0"] / m) * m
        while xm < G["x0"] + w * cell:
            X, _ = to_px(xm, 0, panel)
            d.line([(X, 50), (X, 50 + h * s)], fill=(255, 255, 255) if panel != 1 else (90, 90, 90), width=1)
            xm += m
        zm = math.ceil(G["z0"] / m) * m
        while zm < G["z0"] + h * cell:
            _, Z = to_px(0, zm, panel)
            x_lo = panel * (w * s + gap)
            d.line([(x_lo, Z), (x_lo + w * s, Z)], fill=(255, 255, 255) if panel != 1 else (90, 90, 90), width=1)
            zm += m
        ex, ez = to_px(0, 0, panel)
        ax, az = to_px(0, -0.6 * m, panel)
        d.line([(ex, ez), (ax, az)], fill=(220, 30, 30), width=3)
        d.ellipse([ex - 6, ez - 6, ex + 6, ez + 6], fill=(220, 30, 30), outline=(0, 0, 0))
        for p in pins:
            if p.get("hit") is None:
                continue
            X, Z = to_px(p["hit"][0], p["hit"][2], panel)
            d.line([(ex, ez), (X, Z)], fill=(60, 120, 255), width=1)
            d.ellipse([X - 6, Z - 6, X + 6, Z + 6], fill=(60, 120, 255), outline=(255, 255, 255))
            d.text((X + 8, Z - 6), f'{p["id"]} {p["height_m"]:.2f}m', fill=(255, 255, 0) if panel == 1 else (0, 0, 0))
    d.text((6, 4), title, fill=(0, 0, 0))
    d.text((6, 18), "left: written grid (green walkable, light floor within body radius, grey obstacle, dark no floor, "
                    "orange cut-off) | middle: splats from above, ceiling cut at 1.5 m, green = walkable outline | "
                    "right: collider-mesh rule (diagnostic)", fill=(0, 0, 0))
    d.text((6, 32), f"red = eye (arrow = pano centre, -Z); +X right, +Z down; lines every 1 m; eye height {eye_h:.2f} m",
           fill=(0, 0, 0))
    img.save(path)


# ---------------------------------------------------------------- main

def r4(x):
    if isinstance(x, (list, tuple, np.ndarray)):
        return [r4(v) for v in x]
    return round(float(x), 4)


def parse_pin(s):
    parts = s.split(":")
    if len(parts) != 3:
        raise argparse.ArgumentTypeError("pin must be id:u:v")
    return parts[0], float(parts[1]), float(parts[2])


def jsonable(o):
    if isinstance(o, dict):
        return {k: jsonable(v) for k, v in o.items() if not isinstance(v, np.ndarray) or v.ndim <= 1}
    if isinstance(o, (list, tuple)):
        return [jsonable(v) for v in o]
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (np.floating, np.integer)):
        return o.item()
    if isinstance(o, np.bool_):
        return bool(o)
    return o


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--spz", required=True)
    ap.add_argument("--glb", required=True)
    ap.add_argument("--metric-scale", type=float, required=True, help="World Labs semantics metric_scale_factor")
    ap.add_argument("--ground-offset", type=float, default=None, help="World Labs semantics ground_plane_offset")
    ap.add_argument("--pin", type=parse_pin, action="append", default=[], help="id:u:v (repeatable)")
    ap.add_argument("--start", required=True, help="u,v of the start view")
    ap.add_argument("--out", required=True)
    ap.add_argument("--png", default=None)
    ap.add_argument("--pano", default=None, help="equirectangular panorama, to verify the (u,v) convention")
    ap.add_argument("--report", default=None, help="write a JSON diagnostics report here")
    ap.add_argument("--occupancy", choices=["splat", "mesh"], default="splat")
    ap.add_argument("--cell-m", type=float, default=0.10)
    ap.add_argument("--body-m", type=float, default=0.25)
    ap.add_argument("--floor-tol-m", type=float, default=0.12)
    ap.add_argument("--above-eye-m", type=float, default=0.10)
    ap.add_argument("--min-alpha", type=float, default=0.3, help="splat opacity counted as solid")
    ap.add_argument("--sub", type=int, default=3, help="mesh-rule supersamples per cell side")
    a = ap.parse_args(argv)

    spz = read_spz(a.spz)
    log("spz header", spz["header"])
    mesh, node_tf = load_glb(a.glb)
    log("glb", len(mesh.vertices), "verts", len(mesh.faces), "faces; node transforms identity:",
        all(np.allclose(t, np.eye(4)) for t in node_tf))

    # 1. frame
    best, second, cands = step_frame(spz["xyz"], spz["alpha"], mesh)
    for c in cands:
        log(f"  frame candidate {c['name']:20s} median {c['median']:.4f}  p90 {c['p90']:.4f}")
    if best["median"] > 0.6 * second["median"]:
        log("WARNING: frame decision is not clear-cut")
    to_display = DISPLAY @ best["R"]
    mesh_d = mesh.copy()
    T = np.eye(4)
    T[:3, :3] = to_display
    mesh_d.apply_transform(T)
    caster = Caster(mesh_d)
    P = spz["xyz"] @ DISPLAY.T
    log("ray engine", caster.engine)

    # 2. units and floor
    fl = step_floor(mesh_d, P[:, 1], spz["alpha"], a.metric_scale, a.ground_offset)
    log("floor", fl)
    floor_y, u2m = fl["floor_y"], fl["units_to_m"]

    # 3. grid
    cell = round(a.cell_m / u2m, 4)
    tol = a.floor_tol_m / u2m
    y_top = a.above_eye_m / u2m
    body = a.body_m / u2m
    x0, z0, w, h = grid_frame(mesh_d, cell)
    m_free, m_floor, m_nohit = mesh_rule(caster, x0, z0, w, h, cell, floor_y, tol, y_top, a.sub)
    s_free, s_obst, s_floor, nob, nfl, obst_xz = splat_rule(P, spz["alpha"], x0, z0, w, h, cell, floor_y, tol,
                                                            y_top, a.min_alpha, m_floor)
    s_clear_ok, s_clear = splat_clearance(s_free, s_floor, obst_xz, x0, z0, w, h, cell, body)
    m_walk, m_eroded, m_info, m_sizes = erode_and_pick(m_free, cell, body, x0, z0, a.cell_m)
    s_walk, s_eroded, s_info, s_sizes = erode_and_pick(s_free, cell, body, x0, z0, a.cell_m, eroded=s_clear_ok)
    if a.occupancy == "splat":
        walk, eroded, info, sizes, free, obstacle = s_walk, s_eroded, s_info, s_sizes, s_free, s_obst
    else:
        walk, eroded, info, sizes, free, obstacle = m_walk, m_eroded, m_info, m_sizes, m_free, ~m_free & ~m_nohit
    cm2 = a.cell_m ** 2
    stats = {
        "w": w, "h": h, "cell_units": cell, "x0": x0, "z0": z0, "occupancy": a.occupancy,
        "walkable_m2": float(walk.sum() * cm2), "walkable_cells": int(walk.sum()),
        "eye_cell": info, "components_cells": sizes[:10],
        "splat_rule": {"free_m2": float(s_free.sum() * cm2), "walkable_m2": float(s_walk.sum() * cm2),
                       "eye": s_info},
        "mesh_rule": {"free_m2": float(m_free.sum() * cm2), "walkable_m2": float(m_walk.sum() * cm2),
                      "eye": m_info},
        "agreement": {
            "splat_free_but_mesh_blocked_m2": float((s_free & ~m_free).sum() * cm2),
            "mesh_free_but_splat_blocked_m2": float((m_free & ~s_free).sum() * cm2),
            "both_free_m2": float((m_free & s_free).sum() * cm2),
        },
    }
    log("grid", json.dumps(jsonable(stats)))
    bits = np.packbits(walk.ravel().astype(np.uint8), bitorder="little")

    # 4. pins
    sray = SplatRay(spz)
    pins = step_pins(caster, sray, a.pin, floor_y, u2m)
    for p in pins:
        log("pin", p["id"], {k: (r4(v) if isinstance(v, (float, np.floating, np.ndarray)) else v)
                             for k, v in p.items() if k not in ("id",)})
    su, sv = (float(x) for x in a.start.split(","))
    sd = pano_dir(su, sv)
    sdist, _, _ = caster.first_hit(np.zeros((1, 3)), sd[None, :])
    start_info = {"u": su, "v": sv, "centre_ray_mesh_dist_m": float(sdist[0] * u2m) if np.isfinite(sdist[0]) else None}

    pano_check = None
    if a.pano:
        pano_check = step_pano_check(a.pano, P, spz["rgb"], spz["alpha"], caster)
        log("pano convention check", json.dumps(pano_check))

    bmin, bmax = mesh_d.bounds
    frame_word = "already in the raw splat frame (identity)" if best["name"] == "identity" else \
        f"in the raw splat frame after {best['name']}"
    glb_desc = (f"GLB vertices are {frame_word}: median splat-to-mesh distance {best['median']:.4f} units vs "
                f"{second['median']:.4f} for the next candidate ({second['name']}); display = (x, -y, -z) of the "
                f"GLB vertices, the same 180-degree turn about X as the splats")
    out = {
        "frame": "display (raw splat rotated 180° about X)",
        "glb_transform": glb_desc,
        "units_to_m": r4(u2m),
        "floor_y": r4(floor_y),
        "eye_y": 0,
        "eye_height_m": r4(fl["eye_height_m"]),
        "grid": {"x0": r4(x0), "z0": r4(z0), "cell": r4(cell), "w": w, "h": h,
                 "bits": base64.b64encode(bits.tobytes()).decode("ascii")},
        "pins": [{"id": p["id"], "u": r4(p["u"]), "v": r4(p["v"]),
                  "hit": r4(p["hit"]) if p.get("hit") is not None else None,
                  "dist": r4(p["dist"]) if p.get("dist") is not None else None} for p in pins],
        "start": {"u": r4(su), "v": r4(sv)},
        "bounds": {"min": r4(bmin), "max": r4(bmax)},
    }
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
        f.write("\n")
    log("wrote", a.out)
    G = {"w": w, "h": h, "cell": cell, "x0": x0, "z0": z0, "walk": walk, "eroded": eroded, "free": free,
         "obstacle": obstacle, "mesh_free": m_free, "mesh_walk": m_walk, "mesh_nohit": m_nohit}
    if a.png:
        draw_png(a.png, G, {"P": P, "rgb": spz["rgb"], "scale": spz["scale"], "alpha": spz["alpha"]}, pins,
                 floor_y, u2m, fl["eye_height_m"],
                 f"{a.out.split('/')[-1]}: cell {a.cell_m} m, body {a.body_m} m, {a.occupancy} rule, walkable "
                 f"{stats['walkable_m2']:.1f} m2 (mesh rule {stats['mesh_rule']['walkable_m2']:.1f} m2)")
        log("wrote", a.png)
    if a.report:
        rep = {"spz_header": spz["header"],
               "frame_candidates": [{k: v for k, v in c.items() if k != "R"} for c in cands],
               "floor": fl, "grid": stats, "pins": pins, "start": start_info, "pano_check": pano_check,
               "bounds": {"min": bmin, "max": bmax}}
        with open(a.report, "w") as f:
            json.dump(jsonable(rep), f, indent=1)
        log("wrote", a.report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
