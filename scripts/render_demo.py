"""Render real PTY lines at reading speed. Development dependencies: Pillow and pyte."""

import sys
from pathlib import Path

import pyte
from PIL import Image, ImageDraw, ImageFont

colors = {
    "red": "#ff9085",
    "blue": "#84beff",
    "brown": "#f6cf85",
    "green": "#76deba",
    "white": "#ffffff",
    "default": "#dde7f3",
}


def render(record, font, output):
    terminal = pyte.Screen(100, 32)
    stream = pyte.Stream(terminal)
    face = ImageFont.truetype(font, 17)
    lines = record.read_bytes().decode("ascii").replace("\r", "").splitlines()
    if not 6 < len(lines) < 30 or not lines[4].startswith("$ bindwhy "):
        raise ValueError("Unexpected recording layout")
    frames = []
    for row, line in enumerate(lines):
        if line == "$ result=1":
            break
        stream.feed(line + "\r\n")
        if terminal.cursor.y != row + 1:
            raise ValueError("Wrapped line in terminal capture")
        if row not in (0, 1, 3, 4, 8, 12, len(lines) - 2):
            continue
        image = Image.new("RGB", (1080, 616), "#0e1725")
        draw = ImageDraw.Draw(image)
        for y in range(row + 1):
            for x, cell in terminal.buffer[y].items():
                draw.text(
                    (26 + 10 * x, 22 + 22 * y),
                    cell.data,
                    font=face,
                    fill=colors[cell.fg],
                )
        frames.append(image)
    if len(frames) != 7 or "No files or permissions were modified." not in "\n".join(
        terminal.display
    ):
        raise ValueError("Truncated transcript")
    frames[0].save(
        output,
        save_all=True,
        append_images=frames[1:],
        loop=0,
        duration=[900, 1300, 1700, 1400, 2500, 1400, 4100],
        optimize=True,
    )


if __name__ == "__main__":
    render(Path(sys.argv[1]), sys.argv[2], Path("docs/assets/demo.gif"))
