#!/usr/bin/env python3
"""Generate a synthetic clinical room with the World Labs Atlas Developer API (v2).

Auth: reads ATLAS_API_KEY from macOS Keychain (or env ATLAS_API_KEY) and sends it solely
in the WLT-Api-Key header. The key value is never printed, logged, or written to disk.

Safety rails (free-credit protection):
  - `inspect` and `dry-run` make zero generative calls ($0).
  - `run` requires explicit `--confirm-spend`, defaults to draft (`refine=False`),
    writes every operation start/done/trace + rate/credit response headers to disk,
    appends an audit line to `~/.riscon/testied/atlas-worlds/credits-log.jsonl`, and
    stops immediately on HTTP 402 (`CREDITS_UNAVAILABLE`) or any API error without retrying.

Usage:
  python3 -I tools/atlas_make_world.py inspect
  python3 -I tools/atlas_make_world.py dry-run --room ward --prompt "..." [--views 6]
  python3 -I tools/atlas_make_world.py run --room ward --prompt "..." --views 6 --confirm-spend
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE_URL = "https://api.atlas.worldlabs.ai"
KEYCHAIN_SERVICE = "ATLAS_API_KEY"
OUT_ROOT = Path(os.path.expanduser("~/.riscon/testied/atlas-worlds"))
INTEREST_HEADERS = (
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-reset",
    "x-ratelimit-limit-minute",
    "x-ratelimit-remaining-minute",
    "x-request-id",
    "x-credits-used",
    "x-credits-remaining",
    "x-credit-cost",
)


def load_api_key() -> str:
    env_key = os.environ.get("ATLAS_API_KEY", "").strip()
    if env_key:
        return env_key
    try:
        key = subprocess.check_output(
            ["security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-w"],
            stderr=subprocess.DEVNULL,
        ).decode("utf-8").strip()
    except Exception as exc:
        raise RuntimeError(f"Could not read {KEYCHAIN_SERVICE} from macOS Keychain") from exc
    if not key:
        raise RuntimeError(f"{KEYCHAIN_SERVICE} in macOS Keychain is empty")
    return key


def safe_headers(headers) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in INTEREST_HEADERS or "credit" in lk or "quota" in lk or "cost" in lk or "billing" in lk:
            out[lk] = v
    return out


def api_request(method: str, path: str, key: str, payload: dict | None = None, timeout: int = 120) -> tuple[int, dict, dict[str, str]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        BASE_URL + path,
        data=data,
        method=method,
        headers={
            "WLT-Api-Key": key,
            "Accept": "application/json",
            "User-Agent": "testied-atlas-tool/1.0",
            **({"Content-Type": "application/json"} if data is not None else {}),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}, safe_headers(resp.headers)
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace")
        hdrs = safe_headers(err.headers)
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw[:500]}
        if err.code == 402:
            raise SystemExit(
                f"STOP: HTTP 402 Payment Required (CREDITS_UNAVAILABLE) on {method} {path}. "
                f"Zero retries executed. Details: {json.dumps(body, ensure_ascii=False)[:300]}"
            )
        raise RuntimeError(f"HTTP {err.code} on {method} {path}: {json.dumps(body, ensure_ascii=False)[:600]} hdrs={hdrs}") from err


def quat_from_yaw_pitch_rub(yaw_rad: float, pitch_rad: float = 0.0) -> list[float]:
    """XYZW quaternion in RUB (+X right, +Y up, -Z forward). Matches Three.js YXZ euler."""
    cy, sy = math.cos(yaw_rad * 0.5), math.sin(yaw_rad * 0.5)
    cp, sp = math.cos(pitch_rad * 0.5), math.sin(pitch_rad * 0.5)
    # Ry(yaw) * Rx(pitch)
    return [
        round(cy * sp, 6),
        round(sy * cp, 6),
        round(-sy * sp, 6),
        round(cy * cp, 6),
    ]


def build_indoor_rig(base_camera: dict, num_views: int = 6) -> list[dict]:
    """Construct indoor pinhole target cameras around the room center (past the doorway).

    Scales base camera intrinsics to 1280x720 (Atlas targetCameras allowed resolution) so FOV
    matches the seed image, and uses non-zero translation baselines (required by returnDepth=true).
    """
    src = base_camera["intrinsics"]
    sw, sh = float(src.get("width", 1280)), float(src.get("height", 720))
    tw, th = 1280, 720
    if (int(sw), int(sh)) in {(1280, 720), (960, 720), (528, 704), (720, 1280)}:
        tw, th = int(sw), int(sh)
    intr = {
        "fx": round(float(src["fx"]) * (tw / sw), 4),
        "fy": round(float(src["fy"]) * (th / sh), 4),
        "cx": round(tw * 0.5, 4),
        "cy": round(th * 0.5, 4),
        "width": tw,
        "height": th,
    }
    pos0 = base_camera["extrinsics"]["position"]
    cs = base_camera["extrinsics"].get("coordinateSystem", "rub")

    # RUB axes: +X right, +Y up, -Z forward. +yaw turns left, -yaw turns right.
    # Balanced indoor rig covering entry, left/right flanks, close focal point, elevated corner,
    # and reverse doorway/rear wall views so 360-degree turning stays sharp across all room types.
    presets = [
        ("entry_clear",    ( 0.00,  0.00, -0.85),  0.00, -0.05),
        ("floor_left",     (-0.78,  0.00, -1.25), -0.26, -0.06),
        ("floor_right",    ( 0.72,  0.00, -1.25),  0.26, -0.05),
        ("focal_close",    (-0.18, -0.06, -1.75), -0.05, -0.10),
        ("corner_high",    (-0.90,  0.24, -1.15), -0.36, -0.15),
        ("look_back_door", (-0.65,  0.04, -1.85), -2.75, -0.04),
        ("side_left_360",  (-0.35,  0.02, -1.45),  1.35, -0.05),
        ("side_right_360", ( 0.35,  0.02, -1.45), -1.35, -0.05),
    ]
    cams: list[dict] = []
    for _, (dx, dy, dz), yaw, pitch in presets[:max(1, min(num_views, len(presets)))]:
        cams.append({
            "extrinsics": {
                "position": [round(pos0[0] + dx, 4), round(pos0[1] + dy, 4), round(pos0[2] + dz, 4)],
                "quaternion": quat_from_yaw_pitch_rub(yaw, pitch),
                "coordinateSystem": cs,
            },
            "intrinsics": intr,
        })
    return cams


def log_credit_event(entry: dict) -> None:
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    log_path = OUT_ROOT / "credits-log.jsonl"
    rec = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(), **entry}
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def wait_operation(key: str, op_id: str, out_dir: Path, label: str, max_secs: int = 1800) -> dict:
    deadline = time.time() + max_secs
    last_state = None
    while time.time() < deadline:
        code, op, hdrs = api_request("POST", f"/api/v2/operations/{op_id}:wait", key, {"timeoutSecs": 30}, timeout=60)
        state = (op.get("metadata") or {}).get("stage") or (op.get("metadata") or {}).get("status")
        if state != last_state:
            print(f"[{label}] op={op_id} done={op.get('done')} state={state} hdrs={hdrs}", flush=True)
            last_state = state
        if op.get("done"):
            (out_dir / f"{label}-operation-done.json").write_text(json.dumps(op, indent=2), encoding="utf-8")
            try:
                _, trace, trace_hdrs = api_request("GET", f"/api/v2/operations/{op_id}:trace", key, timeout=60)
                (out_dir / f"{label}-operation-trace.json").write_text(json.dumps(trace, indent=2), encoding="utf-8")
                hdrs = {**hdrs, **trace_hdrs}
            except Exception:
                pass
            log_credit_event({"room": out_dir.name, "step": label, "op_id": op_id, "done": True, "error": op.get("error"), "headers": hdrs})
            if op.get("error"):
                raise RuntimeError(f"[{label}] operation {op_id} failed: {json.dumps(op['error'])[:500]}")
            return op
        time.sleep(2)
    raise TimeoutError(f"[{label}] operation {op_id} timed out after {max_secs}s")


def download_task_asset(key: str, asset: dict, dest: Path) -> int:
    url = asset.get("url")
    asset_id = asset.get("assetId")
    if not url and asset_id:
        _, read_resp, _ = api_request("POST", f"/api/v2/assets/{asset_id}:createReadUrl", key, {})
        url = read_resp.get("readUrl")
    if not url:
        raise RuntimeError(f"Asset missing url and assetId: {list(asset.keys())}")
    data = urllib.request.urlopen(url, timeout=600).read()
    dest.write_bytes(data)
    return len(data)


def cmd_inspect(_args) -> int:
    with urllib.request.urlopen(f"{BASE_URL}/api/v2/health", timeout=20) as r:
        health = json.loads(r.read().decode("utf-8"))
        print("health:", r.status, health)
    key = load_api_key()
    for ep in ("/api/v2/assets", "/api/v2/operations"):
        code, body, hdrs = api_request("GET", ep, key)
        field = ep.rsplit("/", 1)[-1]
        print(f"{ep}: HTTP {code}, count={len(body.get(field, []))}, hdrs={hdrs}")
    return 0


def default_prompt_from_scene(room: str) -> str:
    p = Path(__file__).resolve().parent.parent / "public" / "scene" / f"{room}-room.webp.json"
    if p.exists():
        raw = json.loads(p.read_text(encoding="utf-8")).get("prompt", "")
        if "Text prompt:" in raw:
            raw = raw.split("Text prompt:", 1)[1].strip()
        raw = raw.replace("The 360 scene is faultless.", "").strip()
        return raw
    return f"A clean, quiet modern hospital {room} room, realistic lighting, empty, no people, no text or logos."


def cmd_dry_run(args) -> int:
    out_dir = OUT_ROOT / args.room
    out_dir.mkdir(parents=True, exist_ok=True)
    prompt = args.prompt or default_prompt_from_scene(args.room)
    dummy_cam = {
        "extrinsics": {"position": [0.0, 0.0, 0.0], "quaternion": [0.0, 0.0, 0.0, 1.0], "coordinateSystem": "rub"},
        "intrinsics": {"fx": 720.0, "fy": 720.0, "cx": 640.0, "cy": 360.0, "width": 1280, "height": 720},
    }
    plan = {
        "room": args.room,
        "createdAt": dt.datetime.now(dt.timezone.utc).isoformat(),
        "mode": "dry-run",
        "refine": bool(args.refine),
        "skipMesh": bool(args.skip_mesh),
        "step1_atlasTextToImage": {
            "prompt": prompt,
            "aspectRatio": "16:9",
            "enhancePrompt": True,
            "seed": args.seed,
            "numSamples": 1,
            "returnDepth": True,
        },
        "step2_atlasGenerate": {
            "contextFrames": ["<frame0 from step1>"],
            "targetCameras": build_indoor_rig(dummy_cam, args.views),
            "prompt": prompt,
            "enhancePrompt": False,
            "returnDepth": True,
            "modelParameters": {"seed": args.seed},
        },
        "step3_posedImages2Splats": {
            "prompt": prompt,
            "enhancePrompt": False,
            "refine": bool(args.refine),
            "posedFramesCount": 1 + args.views,
            "targetSplatCounts": None if args.refine else [args.draft_splats],
        },
        "step4_splats2Mesh": None if args.skip_mesh else {
            "cameras": {"strategy": "auto_anchors", "oriented": False},
            "textureMode": "none",
            "targetFaces": 60000,
            "colliderBoxes": {"targetBoxes": 400, "heightAlignVoxels": 1.0},
        },
    }
    plan_path = out_dir / "plan.json"
    plan_path.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"DRY RUN OK (0 credits spent). Plan saved: {plan_path}")
    print(f"  views={args.views}, total posedFrames={1 + args.views}, refine={args.refine}, skipMesh={args.skip_mesh}")
    return 0


def cmd_run(args) -> int:
    if not args.confirm_spend:
        raise SystemExit("Refusing to call paid/credit Atlas endpoints without --confirm-spend. Run `dry-run` first.")
    key = load_api_key()
    out_dir = OUT_ROOT / args.room
    out_dir.mkdir(parents=True, exist_ok=True)
    prompt = args.prompt or default_prompt_from_scene(args.room)

    # Step 1: atlasTextToImage with returnDepth=True (single posed seed frame)
    s1_done_path = out_dir / "s1_t2i-operation-done.json"
    if s1_done_path.exists() and not args.force:
        op1 = json.loads(s1_done_path.read_text(encoding="utf-8"))
        print("[s1_t2i] reusing completed output", s1_done_path, flush=True)
    else:
        payload1 = {
            "prompt": prompt,
            "aspectRatio": "16:9",
            "enhancePrompt": True,
            "seed": args.seed,
            "numSamples": 1,
            "returnDepth": True,
        }
        code, start1, hdrs1 = api_request("POST", "/api/v2/tasks:atlasTextToImage", key, payload1)
        (out_dir / "s1_t2i-operation-start.json").write_text(json.dumps(start1, indent=2), encoding="utf-8")
        log_credit_event({"room": args.room, "step": "s1_t2i", "op_id": start1.get("id"), "status": code, "headers": hdrs1})
        op1 = wait_operation(key, start1["id"], out_dir, "s1_t2i")

    frame0 = op1["response"]["frames"][0]
    (out_dir / "seed-frame.json").write_text(json.dumps(frame0, indent=2), encoding="utf-8")
    download_task_asset(key, frame0["imageAsset"], out_dir / "frame_00.png")
    print(f"[s1_t2i] DONE frame0 keys={list(frame0.keys())} has_cam={bool(frame0.get('camera'))} has_depth={bool(frame0.get('depth'))}", flush=True)
    if args.stop_after == "s1":
        return 0

    # Step 2: atlasGenerate (consistent multi-view indoor RGBD)
    s2_done_path = out_dir / "s2_gen-operation-done.json"
    if s2_done_path.exists() and not args.force:
        op2 = json.loads(s2_done_path.read_text(encoding="utf-8"))
        print("[s2_gen] reusing completed output", s2_done_path, flush=True)
    else:
        # Ensure contextFrame carries only fields accepted by PosedRGBDAsset (by assetId where present).
        def slim_asset(a: dict) -> dict:
            return {"assetId": a["assetId"]} if a.get("assetId") else {"url": a["url"]}

        depth0 = frame0["depth"]
        ctx_depth = (
            {"depthAsset": slim_asset(depth0["depthAsset"]), **({"confidenceAsset": slim_asset(depth0["confidenceAsset"])} if depth0.get("confidenceAsset") else {})}
            if "depthAsset" in depth0
            else {"logDepthAsset": slim_asset(depth0["logDepthAsset"]), "zMin": depth0["zMin"], "zMax": depth0["zMax"]}
        )
        ctx_frame = {
            "imageAsset": slim_asset(frame0["imageAsset"]),
            "camera": frame0["camera"],
            "depth": ctx_depth,
        }
        target_cams = build_indoor_rig(frame0["camera"], args.views)
        payload2 = {
            "contextFrames": [ctx_frame],
            "targetCameras": target_cams,
            "prompt": op1["response"].get("promptUsed") or prompt,
            "enhancePrompt": False,
            "returnDepth": True,
            "modelParameters": {"seed": args.seed},
        }
        (out_dir / "s2_gen-request.json").write_text(json.dumps(payload2, indent=2), encoding="utf-8")
        code, start2, hdrs2 = api_request("POST", "/api/v2/tasks:atlasGenerate", key, payload2)
        (out_dir / "s2_gen-operation-start.json").write_text(json.dumps(start2, indent=2), encoding="utf-8")
        log_credit_event({"room": args.room, "step": "s2_gen", "op_id": start2.get("id"), "status": code, "views": len(target_cams), "headers": hdrs2})
        op2 = wait_operation(key, start2["id"], out_dir, "s2_gen")

    gen_frames = op2["response"]["frames"]
    for i, fr in enumerate(gen_frames, start=1):
        download_task_asset(key, fr["imageAsset"], out_dir / f"frame_{i:02d}.png")
    print(f"[s2_gen] DONE frames={len(gen_frames)} first_keys={list(gen_frames[0].keys()) if gen_frames else []}", flush=True)
    if args.stop_after == "s2":
        return 0

    # Step 3: posedImages2Splats (draft first unless --refine explicitly passed)
    s3_tag = "s3_splats_refined" if args.refine else "s3_splats"
    s3_done_path = out_dir / f"{s3_tag}-operation-done.json"
    if s3_done_path.exists() and not args.force:
        op3 = json.loads(s3_done_path.read_text(encoding="utf-8"))
        print(f"[{s3_tag}] reusing completed output", s3_done_path, flush=True)
    else:
        def slim_asset(a: dict) -> dict:
            return {"assetId": a["assetId"]} if a.get("assetId") else {"url": a["url"]}

        def slim_frame(fr: dict) -> dict:
            d = fr["depth"]
            sd = (
                {"depthAsset": slim_asset(d["depthAsset"]), **({"confidenceAsset": slim_asset(d["confidenceAsset"])} if d.get("confidenceAsset") else {})}
                if "depthAsset" in d
                else {"logDepthAsset": slim_asset(d["logDepthAsset"]), "zMin": d["zMin"], "zMax": d["zMax"]}
            )
            return {"imageAsset": slim_asset(fr["imageAsset"]), "camera": fr["camera"], "depth": sd}

        allowed_dims = {(1280, 720), (720, 1280), (960, 720), (528, 704)}
        all_candidates = [frame0, *gen_frames]
        kept = [
            f for f in all_candidates
            if (int(f["camera"]["intrinsics"]["width"]), int(f["camera"]["intrinsics"]["height"])) in allowed_dims
        ]
        if len(kept) < 2:
            raise RuntimeError(f"Need >=2 posed frames in {allowed_dims}, got {len(kept)}")
        posed_frames = [slim_frame(f) for f in kept]
        print(f"[{s3_tag}] submitting {len(posed_frames)} posedFrames (skipped {len(all_candidates) - len(kept)} unsupported-res seed frames), refine={args.refine}", flush=True)
        payload3: dict = {
            "posedFrames": posed_frames,
            "prompt": op1["response"].get("promptUsed") or prompt,
            "enhancePrompt": False,
            "refine": bool(args.refine),
        }
        if not args.refine:
            payload3["targetSplatCounts"] = [args.draft_splats]
        (out_dir / f"{s3_tag}-request.json").write_text(json.dumps(payload3, indent=2), encoding="utf-8")
        code, start3, hdrs3 = api_request("POST", "/api/v2/tasks:posedImages2Splats", key, payload3)
        (out_dir / f"{s3_tag}-operation-start.json").write_text(json.dumps(start3, indent=2), encoding="utf-8")
        log_credit_event({"room": args.room, "step": s3_tag, "op_id": start3.get("id"), "status": code, "refine": bool(args.refine), "headers": hdrs3})
        op3 = wait_operation(key, start3["id"], out_dir, s3_tag)

    resp3 = op3["response"]
    splat_asset = resp3.get("draftSplat")
    if not splat_asset and resp3.get("refinedSplats"):
        for k, a in resp3["refinedSplats"].items():
            b = download_task_asset(key, a, out_dir / f"{args.room}-atlas-refined-{k}.spz")
            print(f"DOWNLOADED {args.room}-atlas-refined-{k}.spz: {b} bytes", flush=True)
        first_key = sorted(resp3["refinedSplats"].keys(), key=lambda s: int(s) if s.isdigit() else 0)[-1]
        splat_asset = resp3["refinedSplats"][first_key]
        tag = "refined"
        splat_bytes = (out_dir / f"{args.room}-atlas-refined-{first_key}.spz").stat().st_size
        (out_dir / f"{args.room}-atlas-refined.spz").write_bytes((out_dir / f"{args.room}-atlas-refined-{first_key}.spz").read_bytes())
    else:
        if not splat_asset:
            raise RuntimeError(f"No splat returned in posedImages2Splats response: {list(resp3.keys())}")
        tag = "refined" if args.refine else "draft"
        splat_bytes = download_task_asset(key, splat_asset, out_dir / f"{args.room}-atlas-{tag}.spz")
    print(f"DOWNLOADED {args.room}-atlas-{tag}.spz: {splat_bytes} bytes", flush=True)

    # Optional Step 4: splats2Mesh geometry-only collider
    if not args.skip_mesh:
        s4_done_path = out_dir / "s4_mesh-operation-done.json"
        if s4_done_path.exists() and not args.force:
            op4 = json.loads(s4_done_path.read_text(encoding="utf-8"))
        else:
            payload4 = {
                "splatAsset": {"assetId": splat_asset["assetId"]} if splat_asset.get("assetId") else {"url": splat_asset["url"]},
                "cameras": {"strategy": "auto_anchors", "oriented": False},
                "textureMode": "none",
                "targetFaces": 60000,
                "colliderBoxes": {"targetBoxes": 400, "heightAlignVoxels": 1.0},
            }
            code, start4, hdrs4 = api_request("POST", "/api/v2/tasks:splats2Mesh", key, payload4)
            (out_dir / "s4_mesh-operation-start.json").write_text(json.dumps(start4, indent=2), encoding="utf-8")
            log_credit_event({"room": args.room, "step": "s4_mesh", "op_id": start4.get("id"), "status": code, "headers": hdrs4})
            op4 = wait_operation(key, start4["id"], out_dir, "s4_mesh")
        mesh_bytes = download_task_asset(key, op4["response"]["mesh"], out_dir / f"{args.room}-atlas-collider.glb")
        print(f"DOWNLOADED {args.room}-atlas-collider.glb: {mesh_bytes} bytes", flush=True)
        if op4["response"].get("colliderBoxes"):
            box_bytes = download_task_asset(key, op4["response"]["colliderBoxes"], out_dir / f"{args.room}-atlas-boxes.glb")
            print(f"DOWNLOADED {args.room}-atlas-boxes.glb: {box_bytes} bytes", flush=True)

    print(f"DONE room={args.room} out={out_dir} (check credits-log.jsonl and Atlas billing console for exact debit).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="World Labs Atlas v2 room builder (credit-guarded)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("inspect", help="Read-only health/assets/operations check (0 credits)")

    for name in ("dry-run", "run"):
        p = sub.add_parser(name, help="Plan payloads (0 credits)" if name == "dry-run" else "Execute generation")
        p.add_argument("--room", default="ward", choices=["ward", "delivery", "ltc", "restraint", "or", "seclusion"])
        p.add_argument("--prompt", default="")
        p.add_argument("--views", type=int, default=6)
        p.add_argument("--seed", type=int, default=42)
        p.add_argument("--draft-splats", type=int, default=1_000_000)
        p.add_argument("--refine", action="store_true", help="Use expensive refiner (~5000+ credits); off by default")
        p.add_argument("--skip-mesh", action="store_true", help="Skip splats2Mesh collider step to save credits")
        if name == "run":
            p.add_argument("--confirm-spend", action="store_true")
            p.add_argument("--force", action="store_true")
            p.add_argument("--stop-after", choices=["s1", "s2", "s3", "s4"], default="s4")

    args = parser.parse_args()
    if args.cmd == "inspect":
        return cmd_inspect(args)
    if args.cmd == "dry-run":
        return cmd_dry_run(args)
    return cmd_run(args)


if __name__ == "__main__":
    raise SystemExit(main())
