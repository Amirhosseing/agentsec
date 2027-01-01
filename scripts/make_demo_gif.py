#!/usr/bin/env python3
"""Render docs/demo.gif from a real scan of the synthetic risky fixture.

Usage: python3 scripts/make_demo_gif.py <agentsec-binary> [output.gif]

Needs Pillow and the DejaVu Sans Mono font. The text on screen is the exact
output of the commands shown; only the typing is animated.
"""
import os
import shutil
import subprocess
import sys
import tempfile

from PIL import Image, ImageColor, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "examples", "fixtures", "agent-preflight", "risky")
FONT = os.environ.get("DEMO_FONT", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf")
BG, FG, PROMPT, CURSOR = "#0d1117", "#e6edf3", "#3fb950", "#8b949e"
SIZE, LINE, PAD = 18, 25, 22


def shared_palette():
    """One palette for every frame, so colors do not shift between frames."""
    base = ImageColor.getrgb(BG)
    values = []
    for color in (FG, PROMPT, CURSOR):
        top = ImageColor.getrgb(color)
        for step in range(16):
            values += [round(b + (t - b) * step / 15) for b, t in zip(base, top)]
    palette = Image.new("P", (1, 1))
    palette.putpalette(values)
    return palette


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    binary = os.path.abspath(sys.argv[1])
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "docs", "demo.gif")
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "my-agent")
        shutil.copytree(FIXTURE, work)
        with open(os.path.join(work, ".mcp.json"), encoding="utf-8") as fh:
            config = fh.read().rstrip("\n").split("\n")
        proc = subprocess.run([binary, "scan", "."], cwd=work, capture_output=True, text=True)
        if proc.returncode != 2:
            sys.exit("expected exit code 2, got %d: %s" % (proc.returncode, proc.stderr))
        # The temporary parent directory is noise; everything else is verbatim.
        scan = proc.stdout.replace(os.path.realpath(tmp), "~").replace(tmp, "~").rstrip("\n").split("\n")

    font = ImageFont.truetype(FONT, SIZE)
    advance = font.getlength("M")
    screens = [("cat .mcp.json", config), ("agentsec scan .", scan)]
    columns = max(len(line) for _, lines in screens for line in lines)
    rows = max(len(lines) for _, lines in screens) + 1
    size = (int(columns * advance) + 2 * PAD, rows * LINE + 2 * PAD)
    frames, durations = [], []
    palette = shared_palette()

    def frame(typed, lines, ms, cursor):
        image = Image.new("RGB", size, BG)
        draw = ImageDraw.Draw(image)
        draw.text((PAD, PAD), "$ ", font=font, fill=PROMPT)
        draw.text((PAD + 2 * advance, PAD), typed, font=font, fill=FG)
        if cursor:
            x = PAD + (2 + len(typed)) * advance
            draw.rectangle((x, PAD + 2, x + advance - 2, PAD + SIZE + 3), fill=CURSOR)
        for row, line in enumerate(lines, 1):
            draw.text((PAD, PAD + row * LINE), line, font=font, fill=FG)
        frames.append(image.quantize(palette=palette, dither=Image.Dither.NONE))
        durations.append(ms)

    for index, (command, lines) in enumerate(screens):
        frame("", [], 500, True)
        for end in range(1, len(command) + 1):
            frame(command[:end], [], 70, True)
        frame(command, [], 350, False)
        frame(command, lines, 3500 if index == 0 else 9000, False)
    frames[0].save(out, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print("%s: %dx%d, %.1fs, %d KiB" % (out, *size, sum(durations) / 1000, os.path.getsize(out) // 1024))


if __name__ == "__main__":
    main()
