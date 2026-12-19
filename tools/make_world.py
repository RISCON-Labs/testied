"""Generate one synthetic room with the World Labs World API and keep everything it returns.

Usage: python3 tools/make_world.py <name> "<display name>" "<text prompt>"

Writes to ~/.riscon/testied/worlds/<name>/ (outside the site): world.json (the API's answer),
the splats at 100k / 500k / full_res, the collider mesh and the panorama. Copying the parts the
site serves into public/scene/ is a separate, explicit step. The key is read from the macOS
keychain by the API client; it is never printed.
"""
import json
import os
from pathlib import Path
import sys
import time
import urllib.request

if os.environ.get("TESTIED_CORE_DIR"): sys.path.insert(0, os.environ["TESTIED_CORE_DIR"])
import worldlabs_api_client as wl  # noqa: E402

name, display, prompt = sys.argv[1], sys.argv[2], sys.argv[3]
out = os.path.expanduser(f"~/.riscon/testied/worlds/{name}")
os.makedirs(out, exist_ok=True)
Client = next(getattr(wl, n) for n in dir(wl) if isinstance(getattr(wl, n), type) and hasattr(getattr(wl, n), "get_world"))
c = Client()

op = c._request("POST", "/worlds:generate", payload={
    "display_name": display,
    "model": "marble-1.1",
    "tags": ["testied", "synthetic", name],
    "world_prompt": {"type": "text", "text_prompt": prompt},
})
json.dump(op, open(f"{out}/operation-start.json", "w"), indent=1)
op_id = op.get("operation_id") or op.get("name") or op.get("id")
print(name, "operation", op_id, flush=True)

world_id = None
for _ in range(240):  # up to 40 minutes
    time.sleep(10)
    st = c.get_operation(op_id)
    if st.get("done"):
        json.dump(st, open(f"{out}/operation-done.json", "w"), indent=1)
        if st.get("error"):
            sys.exit(f"{name}: generation failed: {st['error']}")
        resp = st.get("response") or {}
        world_id = resp.get("world_id") or (resp.get("world") or {}).get("world_id") or st.get("metadata", {}).get("world_id")
        break
if not world_id:
    sys.exit(f"{name}: no world id (see operation-done.json)")

world = c.get_world(world_id)
world = world.get("world", world)
json.dump(world, open(f"{out}/world.json", "w"), indent=1)
print(name, "world", world_id, flush=True)


def get(url, path):
    assert url.startswith("https://cdn.marble.worldlabs.ai/"), url
    data = urllib.request.urlopen(url, timeout=600).read()
    open(path, "wb").write(data)
    return len(data)


a = world["assets"]
for res, url in a["splats"]["spz_urls"].items():
    print(name, res, get(url, f"{out}/{name}-{res}.spz"), flush=True)
print(name, "collider", get(a["mesh"]["collider_mesh_url"], f"{out}/{name}-collider.glb"), flush=True)
print(name, "pano", get(a["imagery"]["pano_url"], f"{out}/{name}-pano.png"), flush=True)
print(name, "semantics", json.dumps(a["splats"].get("semantics_metadata")), flush=True)
