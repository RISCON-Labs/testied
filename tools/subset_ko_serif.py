#!/usr/bin/env python3
"""Rebuild Testied KO Serif, the Hangul face for headings, from Geist Serif KR at weight 400.

Usage: python3 tools/subset_ko_serif.py <GeistSerifKR-VF.ttf>
Needs fontTools and brotli. Run it after the Korean copy changes; the file name carries
the content hash because /fonts/* is served as immutable. The same source and copy give
the same bytes.
Upstream: https://github.com/cmg8431/geist-serif-kr v0.100 (SIL OFL 1.1, no Reserved Font Name)
The subset is a modified version, so it carries its own name.
"""
import glob
import hashlib
import io
import os
import re
import sys

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

PUB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "public")
FONTS = os.path.join(PUB, "fonts")
WEIGHT = 400
FAMILY = "Testied KO Serif"
PS_NAME = "TestiedKOSerif-Regular"
PATTERN = "testied-ko-serif-[0-9]*-*.woff2"
TEXTS = ("ko/index.html", "ko/verifier/index.html", "ko/partner-charter/index.html", "404.html", "scripts/*.js", "data/*sample*.json")
REFERENCES = ("styles/site.css", "styles/verifier.css", "ko/index.html", "ko/verifier/index.html", "ko/partner-charter/index.html")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


# The language menu names each language in its own script and sets it in the body face, not in this one.
LANGUAGE_NAME = re.compile(r'<span class="lang-option-name">[^<]*</span>')


def is_cjk(c):
    o = ord(c)
    return (0x1100 <= o <= 0x11FF or 0x3000 <= o <= 0x33FF or 0x4E00 <= o <= 0x9FFF
            or 0xAC00 <= o <= 0xD7A3 or 0xFF00 <= o < 0xFFF0)


def rename(font):
    table = font["name"]
    copyright_line = table.getDebugName(0)
    table.names = []
    for name_id, value in {
        0: f"{copyright_line} Modified subset of an SIL OFL 1.1 Korean serif font; renamed by RISCON Labs.",
        1: FAMILY, 2: "Regular", 3: f"1.000;RISCON;{PS_NAME}", 4: FAMILY, 5: "Version 1.000", 6: PS_NAME,
        8: "RISCON Labs", 13: "SIL Open Font License, Version 1.1", 14: "https://openfontlicense.org/",
        16: FAMILY, 17: "Regular",
    }.items():
        table.setName(value, name_id, 3, 1, 0x409)


def build(source, chars):
    font = TTFont(source, recalcTimestamp=False)
    font = instantiateVariableFont(font, {axis.axisTag: axis.defaultValue for axis in font["fvar"].axes})
    options = subset.Options()
    options.layout_features = ["ccmp", "kern", "liga", "locl"]
    options.name_IDs = ["*"]
    options.drop_tables += ["STAT", "BASE", "vhea", "vmtx"]
    cutter = subset.Subsetter(options)
    cutter.populate(unicodes=[ord(c) for c in chars])
    cutter.subset(font)
    rename(font)
    font["OS/2"].usWeightClass = WEIGHT
    font.flavor = "woff2"
    out = io.BytesIO()
    font.save(out)
    return out.getvalue()


def main(source):
    paths = sorted(p for pattern in TEXTS for p in glob.glob(os.path.join(PUB, pattern)))
    chars = {c for p in paths for c in LANGUAGE_NAME.sub("", read(p)) if is_cjk(c)} | set("·…→←↑↓×÷°%")
    missing = sorted(chars - {chr(o) for o in TTFont(source).getBestCmap()})
    if missing:
        sys.exit(f"the source has no glyph for: {''.join(missing)}")
    data = build(source, chars)
    name = f"testied-ko-serif-{WEIGHT}-{hashlib.sha256(data).hexdigest()[:10]}.woff2"
    current = glob.glob(os.path.join(FONTS, PATTERN))
    if len(current) > 1:
        sys.exit(f"expected at most one {PATTERN}, found {len(current)}")
    target = os.path.join(FONTS, name)
    if current:
        os.replace(current[0], target)
    with open(target, "wb") as f:
        f.write(data)
    for rel in REFERENCES:
        path = os.path.join(PUB, rel)
        old = read(path)
        new = re.sub(r"testied-ko-serif-\d+-[0-9a-f]{10}\.woff2", name, old)
        if name not in new:
            sys.exit(f"{rel} does not reference testied-ko-serif-<weight>-<hash>.woff2")
        if new != old:
            with open(path, "w", encoding="utf-8") as f:
                f.write(new)
    hangul = sum("가" <= c <= "힣" for c in chars)
    print(f"{name}: {len(data)} bytes, {len(chars)} characters ({hangul} Hangul syllables)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
