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
from PIL import ImageGrab  # noqa: E402

from poly_gui import THEME_PATH, PolyZipApp, BG_MAIN  # noqa: E402


def grab_window(app: PolyZipApp, path: str) -> None:
    app.update_idletasks()
    app.update()
    time.sleep(0.35)
    app.update()
    # Prefer native window geometry for a tight crop.
    try:
        x = app.winfo_rootx()
        y = app.winfo_rooty()
        w = app.winfo_width()
        h = app.winfo_height()
        # Slight inset avoids window-manager shadows on some X setups.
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

    app = PolyZipApp()
    app.geometry("1100x800+40+40")
    app.configure(fg_color=BG_MAIN)
    app.update()
    time.sleep(0.5)

    # Seed a bit of realistic demo state for prettier shots.
    demo_cover = os.path.join(OUT_DIR, "demo_cover.png")
    if not os.path.isfile(demo_cover):
        from PIL import Image, ImageDraw

        im = Image.new("RGB", (640, 400), (11, 20, 25))
        d = ImageDraw.Draw(im)
        d.rectangle((40, 40, 600, 360), outline=(6, 182, 212), width=3)
        d.text((70, 180), "PolyZip cover", fill=(34, 211, 238))
        im.save(demo_cover)

    app.pack_cover.set(demo_cover)
    app.pack_output.set(os.path.join(OUT_DIR, "demo_poly.png"))
    app._payload_files = [os.path.join(ROOT, "README.md"), os.path.join(ROOT, "LICENSE")]
    app._refresh_payload_list()
    app._append_log("[demo] Cover and payload selected — ready to pack.")

    shots = [
        ("Pack", "gui-pack.png"),
        ("Extract", "gui-extract.png"),
        ("Detect", "gui-detect.png"),
        ("Chat", "gui-chat.png"),
    ]
    for view, filename in shots:
        app._show(view)
        if view == "Extract":
            app.extract_input.set(os.path.join(OUT_DIR, "demo_poly.png"))
            app.extract_output.set(os.path.join(OUT_DIR, "extracted"))
            app._append_log("[demo] Waiting to extract hidden members.")
        elif view == "Detect":
            app.detect_target.set(os.path.join(OUT_DIR, "demo_poly.png"))
            app.detect_folder.set(OUT_DIR)
        elif view == "Chat":
            app.chat_cover.set(demo_cover)
            app.chat_output.set(os.path.join(OUT_DIR, "chat_poly.png"))
            app.chat_title.delete(0, "end")
            app.chat_title.insert(0, "Secure Notes")
        app.update()
        grab_window(app, os.path.join(OUT_DIR, filename))

    app.destroy()
    print("done")


if __name__ == "__main__":
    main()
