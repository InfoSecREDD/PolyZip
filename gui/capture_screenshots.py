#!/usr/bin/env python3
"""Capture PolyZip GUI screenshots for the README (requires a display / Xvfb)."""

from __future__ import annotations

import os
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SCRIPT_DIR)
OUT_DIR = os.path.join(ROOT, "docs", "screenshots")
sys.path.insert(0, ROOT)
os.chdir(ROOT)

import customtkinter as ctk  # noqa: E402
from PIL import Image, ImageDraw, ImageFont, ImageGrab  # noqa: E402

from poly_gui import THEME_PATH, PolyZipApp, BG_MAIN  # noqa: E402


def make_demo_cover(path: str) -> None:
    im = Image.new("RGB", (720, 480), (5, 12, 18))
    d = ImageDraw.Draw(im)
    # cyber grid
    for x in range(0, 720, 24):
        d.line((x, 0, x, 480), fill=(12, 32, 42))
    for y in range(0, 480, 24):
        d.line((0, y, 720, y), fill=(12, 32, 42))
    d.rectangle((36, 36, 684, 444), outline=(6, 182, 212), width=3)
    d.rectangle((48, 48, 672, 432), outline=(14, 116, 144), width=1)
    d.text((70, 160), "POLYZIP", fill=(103, 232, 249))
    d.text((70, 210), "cover signal // demo", fill=(126, 163, 175))
    d.text((70, 280), "HIDE ANYTHING IN PLAIN SIGHT", fill=(34, 211, 238))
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

    app = PolyZipApp()
    app.geometry("1200x820+20+20")
    app.configure(fg_color=BG_MAIN)
    app.update()
    time.sleep(0.8)  # let boot glitch + backdrop tick

    # Seed pack state
    app.pack_cover.set(demo_cover)
    app.pack_output.set(os.path.join(OUT_DIR, "demo_poly.png"))
    app._payload_files = [os.path.join(ROOT, "README.md"), os.path.join(ROOT, "LICENSE")]
    app._refresh_payload_list()
    app._views["Pack"].preview.show_path(demo_cover)
    app._append_log("> demo cover locked — preview online")

    shots = [
        ("Pack", "gui-pack.png"),
        ("Extract", "gui-extract.png"),
        ("Detect", "gui-detect.png"),
        ("Chat", "gui-chat.png"),
    ]
    for view, filename in shots:
        app._show(view)
        if view == "Extract":
            # Pack a real polyglot so extract preview shows a valid cover.
            import subprocess

            poly = os.path.join(OUT_DIR, "demo_poly.png")
            if not os.path.isfile(poly) or os.path.getsize(poly) < 1000:
                subprocess.run(
                    [sys.executable, "poly.py", "pack", demo_cover, "README.md", poly],
                    check=False,
                    capture_output=True,
                )
            app.extract_input.set(poly)
            app.extract_output.set(os.path.join(OUT_DIR, "extracted"))
            app._views["Extract"].preview.show_path(poly)
            app._append_log("> polyglot preview armed")
        elif view == "Detect":
            poly = os.path.join(OUT_DIR, "demo_poly.png")
            app.detect_target.set(poly)
            app.detect_folder.set(OUT_DIR)
            app._views["Detect"].preview.show_path(poly)
        elif view == "Chat":
            app.chat_cover.set(demo_cover)
            app.chat_output.set(os.path.join(OUT_DIR, "chat_poly.png"))
            app.chat_title.delete(0, "end")
            app.chat_title.insert(0, "Secure Notes")
            app._views["Chat"].preview.show_path(demo_cover)
        app.update()
        time.sleep(0.35)
        grab_window(app, os.path.join(OUT_DIR, filename))

    app.destroy()
    print("done")


if __name__ == "__main__":
    main()
