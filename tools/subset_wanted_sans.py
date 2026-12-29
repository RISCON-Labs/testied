#!/usr/bin/env python3
"""Rebuild the Korean subset of Wanted Sans for the home, verifier and charter pages.

Usage: python3 tools/subset_wanted_sans.py <WantedSansVariable.ttf>
Needs fontTools and brotli. Run it after the Korean copy changes; the file name carries
the content hash because /fonts/* is served as immutable. The same source and copy give
the same bytes.
Upstream: https://github.com/wanteddev/wanted-sans (SIL OFL 1.1, no reserved font name)
"""
import glob
import hashlib
import os
import re
import subprocess
import sys
import tempfile

PUB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "public")
FONTS = os.path.join(PUB, "fonts")
PAGES = ("ko/index.html", "ko/verifier/index.html", "ko/partner-charter/index.html")
SCRIPTS = ("verifier.js", "delivery.js", "rooms.js", "room-dialog.js", "intake.js", "clinical-verifier.js", "verifier-stage.js")
REFERENCES = ("styles/site.css", "styles/verifier.css", "ko/index.html", "ko/verifier/index.html", "ko/partner-charter/index.html")


def read(*parts):
    with open(os.path.join(PUB, *parts), encoding="utf-8") as f:
        return f.read()


def is_cjk(c):
    o = ord(c)
    return (0x1100 <= o <= 0x11FF or 0x3000 <= o <= 0x33FF or 0x4E00 <= o <= 0x9FFF
            or 0xAC00 <= o <= 0xD7A3 or 0xFF00 <= o < 0xFFF0)


def main(source):
    text = "".join(read(*p.split("/")) for p in PAGES) + "".join(read("scripts", s) for s in SCRIPTS)
    for path in glob.glob(os.path.join(PUB, "data", "*sample*.json")):
        with open(path, encoding="utf-8") as f:
            text += f.read()
    chars = {c for c in text if is_cjk(c)} | set("·…→←↑↓±×÷°%")
    current = glob.glob(os.path.join(FONTS, "wanted-sans-ko-*.woff2"))
    if len(current) != 1:
        sys.exit(f"expected one wanted-sans-ko-*.woff2, found {len(current)}")
    with tempfile.TemporaryDirectory() as tmp:
        ranged, charset, out = (os.path.join(tmp, n) for n in ("wanted.ttf", "chars.txt", "out.woff2"))
        with open(charset, "w", encoding="utf-8") as f:
            f.write("".join(sorted(chars)))
        subprocess.run([sys.executable, "-m", "fontTools.varLib.instancer", source, "wght=400:700", "--no-recalc-timestamp", "-o", ranged], check=True)
        subprocess.run([sys.executable, "-m", "fontTools.subset", ranged, "--flavor=woff2", "--layout-features=*",
                        f"--text-file={charset}", f"--output-file={out}"], check=True)
        with open(out, "rb") as f:
            data = f.read()
    name = f"wanted-sans-ko-{hashlib.sha256(data).hexdigest()[:10]}.woff2"
    with open(current[0], "wb") as f:
        f.write(data)
    os.replace(current[0], os.path.join(FONTS, name))
    for rel in REFERENCES:
        src = read(*rel.split("/"))
        with open(os.path.join(PUB, *rel.split("/")), "w", encoding="utf-8") as f:
            f.write(re.sub(r"wanted-sans-ko-[0-9a-f]{10}\.woff2", name, src))
    print(f"{name}: {len(data)} bytes, {len(chars)} characters")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
