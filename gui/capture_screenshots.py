#!/usr/bin/env python3
"""Capture PolyZip GUI screenshots for the README (requires a display / Xvfb)."""

from __future__ import annotations

import os
import subprocess
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SCRIPT_DIR)
OUT_DIR = os.path.join(ROOT, "docs", "screenshots")
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import customtkinter as ctk  # noqa: E402
from PIL import Image, ImageDraw, ImageGrab  # noqa: E402

from poly_gui import THEME_PATH, PolyZipApp, BG_MAIN  # noqa: E402


def make_demo_cover(path: str) -> None:
    """Photographic-looking cover so README screenshots clearly show previews."""
    im = Image.new("RGB", (720, 480), (18, 28, 48))
    d = ImageDraw.Draw(im)
    # sky gradient
    for y in range(480):
        t = y / 479
        r = int(18 + (40 - 18) * t)
        g = int(40 + (90 - 40) * t)
        b = int(70 + (120 - 70) * t)
        d.line((0, y, 720, y), fill=(r, g, b))
    # sun
    d.ellipse((480, 60, 620, 200), fill=(255, 180, 70))
    # hills
    d.polygon([(0, 480), (0, 320), (180, 260), (360, 340), (520, 280), (720, 360), (720, 480)], fill=(20, 90, 80))
    d.polygon([(0, 480), (0, 380), (220, 330), (400, 400), (600, 350), (720, 410), (720, 480)], fill=(12, 60, 55))
    d.rectangle((24, 24, 696, 456), outline=(6, 182, 212), width=3)
    d.text((40, 40), "POLYZIP COVER", fill=(230, 250, 255))
    im.save(path)


def grab_window(app: PolyZipApp, path: str) -> None:
    app.update_idletasks()
    app.update()
    time.sleep(0.55)
    app.update()
    try:
        x = app.winfo_rootx()
        y = app.winfo_rooty()
        w = app.winfo_width()
        h = app.winfo_height()
        bbox = (x + 2, y + 2, x + w - 2, y + h - 2)
        img = ImageGrab.grab(bbox=bbox)
    except Exception:
        img = ImageGrab.grab()
    img.save(path, "PNG")
    print(f"saved {path} ({img.size[0]}x{img.size[1]})")


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    ctk.set_appearance_mode("dark")
    if os.path.isfile(THEME_PATH):
        ctk.set_default_color_theme(THEME_PATH)

    demo_cover = os.path.join(OUT_DIR, "demo_cover.png")
    make_demo_cover(demo_cover)
    poly = os.path.join(OUT_DIR, "demo_poly.png")
    subprocess.run(
        [sys.executable, "poly.py", "pack", demo_cover, "README.md", poly],
        check=False,
        capture_output=True,
    )

    app = PolyZipApp()
    app.geometry("1200x820+20+20")
    app.configure(fg_color=BG_MAIN)
    app.update()
    time.sleep(0.8)

    # Seed every screen with a real cover so previews are visible and identical.
    app.pack_cover.set(demo_cover)
    app.pack_output.set(poly)
    app._payload_files = [os.path.join(ROOT, "README.md"), os.path.join(ROOT, "LICENSE")]
    app._refresh_payload_list()
    app._set_preview("Pack", demo_cover, force=True)

    app.extract_input.set(poly)
    app.extract_output.set(os.path.join(OUT_DIR, "extracted"))
    app._set_preview("Extract", poly, force=True)

    app.detect_target.set(poly)
    app.detect_folder.set(OUT_DIR)
    app._set_preview("Detect", poly, force=True)

    app.chat_cover.set(demo_cover)
    app.chat_output.set(os.path.join(OUT_DIR, "chat_poly.png"))
    app.chat_title.delete(0, "end")
    app.chat_title.insert(0, "Secure Notes")
    app._set_preview("Chat", demo_cover, force=True)

    app._append_log("> demo covers locked — previews online on all modules")

    for view, filename in (
        ("Pack", "gui-pack.png"),
        ("Extract", "gui-extract.png"),
        ("Detect", "gui-detect.png"),
        ("Chat", "gui-chat.png"),
    ):
        app._show(view)
        app.update()
        time.sleep(0.4)
        # Assert preview actually loaded before capture
        prev = app._views[view].preview
        assert prev._has_image, f"{view} preview missing image for {prev._path}"
        grab_window(app, os.path.join(OUT_DIR, filename))

    app.destroy()
    print("done")


if __name__ == "__main__":
    main()
