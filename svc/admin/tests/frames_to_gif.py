#!/usr/bin/env python3
"""The frames of screenshots.mjs (NNN-MILLISECONDS.png) as one GIF: frames_to_gif.py FRAMES_DIR OUT.gif   (needs Pillow)"""
import glob
import os
import sys

from PIL import Image

src, out = sys.argv[1:3]
names = sorted(glob.glob(os.path.join(src, "*.png")))
frames = [Image.open(n).convert("RGB") for n in names]
frames = [f.resize((960, round(f.height * 960 / f.width)), Image.LANCZOS) for f in frames]
sheet = Image.new("RGB", (960, frames[0].height * len(frames)))      # one palette for all, so that the colours do not flicker
for i, f in enumerate(frames):
    sheet.paste(f, (0, i * f.height))
pal = sheet.quantize(256, method=Image.Quantize.MAXCOVERAGE, dither=Image.Dither.NONE)      # keeps the few amber and red pixels
frames = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f in frames]
ms = [int(os.path.basename(n)[:-4].split("-")[1]) for n in names]
frames[0].save(out, save_all=True, append_images=frames[1:], duration=ms, loop=0, optimize=True)
print(f"{out}: {len(frames)} frames, {os.path.getsize(out) // 1024} KB")
