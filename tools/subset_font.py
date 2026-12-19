"""Cut Pretendard down to the characters the Korean page actually uses.

The full variable font is about 2 MB; the Korean page needs a few hundred Hangul syllables.
Characters typed into the tamper fields that are not in the subset fall back to the system
Korean font, glyph by glyph. Fonts are cached as immutable, so the file name carries a hash of
its content; this tool points the stylesheet and the Korean page's preload at the new name.
Re-run after changing Korean copy:
  uv run --with fonttools --with brotli python -I tools/subset_font.py
"""
import hashlib
import os
import re
import subprocess
import sys

SITE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUB = os.path.join(SITE, "public")
SRC = os.path.join(SITE, "tools", "fonts", "PretendardVariable.woff2")
FONTS = os.path.join(PUB, "fonts")
OUT = os.path.join(FONTS, "pretendard-ko-subset.tmp.woff2")

text = open(os.path.join(PUB, "ko", "index.html"), encoding="utf-8").read()
for extra_rel in (("ko", "verifier", "index.html"), ("ko", "partner-charter", "index.html"), ("scripts", "clinical-verifier.js")):
    extra_path = os.path.join(PUB, *extra_rel)
    if os.path.exists(extra_path):
        text += "\n" + open(extra_path, encoding="utf-8").read()
text = re.sub(r"<[^>]+>", " ", text)  # tags are not rendered, but their JSON strings are kept
chars = set(text)
chars.update(chr(c) for c in range(0x20, 0x7F))  # Latin, digits, punctuation
chars.update("·…–—‘’“”₩→←↑↓±×÷°%")
chars = "".join(sorted(c for c in chars if c.isprintable()))
tmp = os.path.join(SITE, "tools", "fonts", "subset-chars.txt")
open(tmp, "w", encoding="utf-8").write(chars)
subprocess.run([sys.executable, "-m", "fontTools.subset", SRC, f"--text-file={tmp}", "--flavor=woff2",
                "--layout-features=*", f"--output-file={OUT}"], check=True)
data = open(OUT, "rb").read()
name = f"pretendard-ko-{hashlib.sha256(data).hexdigest()[:10]}.woff2"
for old in os.listdir(FONTS):
    if old.startswith("pretendard-ko-") and old != os.path.basename(OUT):
        os.remove(os.path.join(FONTS, old))
os.replace(OUT, os.path.join(FONTS, name))
for rel in ("styles/site.css", "styles/verifier.css", "ko/index.html", "ko/verifier/index.html", "ko/partner-charter/index.html"):
    path = os.path.join(PUB, rel)
    if not os.path.exists(path):
        continue
    src = open(path, encoding="utf-8").read()
    open(path, "w", encoding="utf-8").write(re.sub(r"/fonts/pretendard-ko-[0-9a-z.-]+[.]woff2", f"/fonts/{name}", src))
hangul = sum(1 for c in chars if "\uac00" <= c <= "\ud7a3")
print(f"{name}: {len(data)} bytes, {len(chars)} characters ({hangul} Hangul syllables)")
