#!/usr/bin/env python3
"""
PolyZip GUI — cyber-styled cross-platform front-end for PolyZip.

Consistent tool screens (controls + live cover preview + activity feed),
subtle HUD animations, and dark-cyan neon accents. Wraps poly.py via CLI.
"""

from __future__ import annotations

import importlib
import os
import platform
import queue
import re
import site
import subprocess
import sys
import threading
from typing import Callable, Optional

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox
except ImportError as exc:
    sys.stderr.write(
        "PolyZip GUI requires Tkinter, and this Python build does not include it.\n"
        "On macOS, install Tk support for that interpreter "
        "(Homebrew: brew install python-tk) or use a Python that ships with Tk.\n"
        f"Details: {exc}\n"
    )
    raise SystemExit(1) from exc

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
POLY_SCRIPT = os.path.join(SCRIPT_DIR, "poly.py")
THEME_PATH = os.path.join(SCRIPT_DIR, "gui", "themes", "dark_cyan.json")

# ── cyber palette ───────────────────────────────────────────────────────
CYAN = "#0E7490"
CYAN_BRIGHT = "#06B6D4"
CYAN_SOFT = "#67E8F9"
CYAN_GLOW = "#22D3EE"
CYAN_DIM = "#134E5A"
CYAN_DEEP = "#0A3A44"
BG_VOID = "#050A0E"
BG_MAIN = "#070F14"
BG_SIDE = "#061015"
BG_PANEL = "#0B1620"
BG_PANEL_2 = "#0E1C27"
BG_INPUT = "#10212C"
BG_PREVIEW = "#08141B"
TEXT = "#E8F7FA"
TEXT_MUTED = "#7EA3AF"
TEXT_DIM = "#4E6B75"
DANGER = "#FB7185"
SUCCESS = "#34D399"
WARN = "#FBBF24"

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".ico"}
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


_GUI_PACKAGES = (("customtkinter", "customtkinter"), ("pillow", "PIL"))


def _missing_gui_packages() -> list[str]:
    missing = []
    for pkg, mod in _GUI_PACKAGES:
        try:
            importlib.import_module(mod)
        except ImportError:
            missing.append(pkg)
    return missing


def _refresh_import_path() -> None:
    """Make a just-created user site-packages directory visible to this process.

    Python adds the user site directory to sys.path only if it already exists
    at startup. A first-run `pip install --user` can create that directory
    after startup, so the current process still cannot import the new packages.
    """
    importlib.invalidate_caches()
    try:
        user_site = site.getusersitepackages()
    except Exception:
        return
    if user_site and os.path.isdir(user_site):
        site.addsitedir(user_site)


def _project_venv_dir() -> str:
    return os.path.join(SCRIPT_DIR, ".poly_venv")


def _project_venv_python() -> Optional[str]:
    if platform.system() == "Windows":
        candidate = os.path.join(_project_venv_dir(), "Scripts", "python.exe")
    else:
        candidate = os.path.join(_project_venv_dir(), "bin", "python")
    return candidate if os.path.isfile(candidate) else None


def _running_in_project_venv() -> bool:
    return os.path.abspath(sys.prefix) == os.path.abspath(_project_venv_dir())


def _reexec(python: str) -> None:
    os.execv(python, [python, os.path.abspath(__file__), *sys.argv[1:]])


def _python_has_gui_packages(python: str) -> bool:
    result = subprocess.run(
        [python, "-c", "import customtkinter, PIL"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return result.returncode == 0


def _pip_install(python: str, packages: list[str], *, quiet: bool = False) -> bool:
    result = subprocess.run(
        [python, "-m", "pip", "install", *packages],
        stdout=subprocess.DEVNULL if quiet else None,
        stderr=subprocess.DEVNULL if quiet else None,
    )
    return result.returncode == 0


def _ensure_project_venv() -> str:
    existing = _project_venv_python()
    if existing:
        return existing
    venv_dir = _project_venv_dir()
    print(f"[*] Creating virtual environment in {venv_dir}", flush=True)
    try:
        subprocess.check_call([sys.executable, "-m", "venv", venv_dir])
    except (OSError, subprocess.CalledProcessError) as exc:
        print(
            "[!] Could not create .poly_venv for the GUI dependencies.\n"
            "    Create it and install the GUI requirements:\n"
            "    python3 -m venv .poly_venv\n"
            "    .poly_venv/bin/python -m pip install -r requirements-gui.txt\n"
            f"    Details: {exc}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    created = _project_venv_python()
    if not created:
        print("[!] Virtual environment was created, but its Python was not found.", file=sys.stderr)
        raise SystemExit(1)
    return created


def _install_gui_packages_in_project_venv(packages: list[str]) -> None:
    if _running_in_project_venv():
        print(
            "[!] Could not install GUI dependencies in .poly_venv.\n"
            "    Run: .poly_venv/bin/python -m pip install -r requirements-gui.txt",
            file=sys.stderr,
        )
        raise SystemExit(1)
    print("[*] This Python cannot install packages into the system environment.", flush=True)
    print("[*] Installing GUI dependencies in .poly_venv instead.", flush=True)
    venv_python = _ensure_project_venv()
    if not _pip_install(venv_python, packages):
        print(
            "[!] Could not install GUI dependencies in .poly_venv.\n"
            "    Run: .poly_venv/bin/python -m pip install -r requirements-gui.txt",
            file=sys.stderr,
        )
        raise SystemExit(1)
    _reexec(venv_python)


def ensure_gui_deps() -> None:
    missing = _missing_gui_packages()
    if not missing:
        return
    venv_python = _project_venv_python()
    if (
        venv_python
        and not _running_in_project_venv()
        and _python_has_gui_packages(venv_python)
    ):
        _reexec(venv_python)
    print(f"[*] Installing GUI dependencies: {', '.join(missing)}", flush=True)
    if not _pip_install(sys.executable, missing, quiet=True):
        # Homebrew and other PEP 668 Pythons refuse installs outside a virtualenv.
        _install_gui_packages_in_project_venv(missing)
        return
    _refresh_import_path()
    if not _missing_gui_packages():
        return
    # A fresh interpreter sees the new user site directory at startup.
    if os.environ.get("POLYZIP_GUI_REEXEC") != "1":
        os.environ["POLYZIP_GUI_REEXEC"] = "1"
        _reexec(sys.executable)
    print(
        "[!] GUI dependencies were installed but could not be imported.\n"
        "    Run: python3 -m pip install -r requirements-gui.txt",
        file=sys.stderr,
    )
    raise SystemExit(1)


ensure_gui_deps()

import customtkinter as ctk  # noqa: E402
from PIL import Image, ImageDraw, ImageTk  # noqa: E402


def poly_python() -> str:
    if platform.system() == "Windows":
        candidate = os.path.join(SCRIPT_DIR, ".poly_venv", "Scripts", "python.exe")
    else:
        candidate = os.path.join(SCRIPT_DIR, ".poly_venv", "bin", "python")
    return candidate if os.path.isfile(candidate) else sys.executable


def mono(size: int = 12, weight: str = "normal") -> ctk.CTkFont:
    family = "Consolas" if platform.system() == "Windows" else "Courier New"
    return ctk.CTkFont(family=family, size=size, weight=weight)


def ui_font(size: int = 13, weight: str = "normal") -> ctk.CTkFont:
    if platform.system() == "Darwin":
        family = "Menlo"
    elif platform.system() == "Windows":
        family = "Segoe UI"
    else:
        family = "DejaVu Sans"
    return ctk.CTkFont(family=family, size=size, weight=weight)


def human_size(n: int) -> str:
    units = ["B", "KB", "MB", "GB"]
    size = float(n)
    for u in units:
        if size < 1024 or u == units[-1]:
            return f"{size:.0f} {u}" if u == "B" else f"{size:.1f} {u}"
        size /= 1024
    return f"{n} B"


# ── CLI runner ──────────────────────────────────────────────────────────
class PolyRunner:
    def __init__(self, on_line: Callable[[str], None], on_done: Callable[[int], None]):
        self.on_line = on_line
        self.on_done = on_done
        self._proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()

    def cancel(self) -> None:
        with self._lock:
            if self._proc and self._proc.poll() is None:
                self._proc.terminate()

    def run(self, args: list[str], cwd: Optional[str] = None) -> None:
        def worker() -> None:
            cmd = [poly_python(), POLY_SCRIPT, *args]
            env = os.environ.copy()
            env["PYTHONUNBUFFERED"] = "1"
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    cwd=cwd or SCRIPT_DIR,
                    env=env,
                )
            except Exception as exc:  # noqa: BLE001
                self.on_line(f"[!] Failed to start PolyZip: {exc}")
                self.on_done(1)
                return
            with self._lock:
                self._proc = proc
            assert proc.stdout is not None
            for raw in proc.stdout:
                line = strip_ansi(raw).rstrip("\n")
                if line.strip():
                    self.on_line(line)
            code = proc.wait()
            with self._lock:
                self._proc = None
            self.on_done(code)

        threading.Thread(target=worker, daemon=True).start()


# ── animated cyber chrome ───────────────────────────────────────────────
class CyberBackdrop(tk.Canvas):
    """Void canvas with drifting grid + scanline sweep."""

    def __init__(self, master, **kwargs):
        super().__init__(
            master,
            highlightthickness=0,
            bg=BG_VOID,
            bd=0,
            **kwargs,
        )
        self._phase = 0.0
        self._scan = 0
        self.bind("<Configure>", self._redraw)
        self.after(40, self._tick)

    def _redraw(self, _event=None) -> None:
        self.delete("all")
        w = max(self.winfo_width(), 2)
        h = max(self.winfo_height(), 2)
        step = 28
        offset = int(self._phase) % step
        for x in range(-step + offset, w + step, step):
            self.create_line(x, 0, x, h, fill="#0C1E28")
        for y in range(-step + offset, h + step, step):
            self.create_line(0, y, w, y, fill="#0C1E28")
        # soft vignette corners via arcs of cyan haze
        self.create_oval(-80, -80, 180, 180, outline="", fill="#0A2030")
        self.create_oval(w - 160, h - 160, w + 80, h + 80, outline="", fill="#071820")
        # scanline
        y = self._scan % (h + 40) - 20
        self.create_rectangle(0, y, w, y + 3, outline="", fill="#0E3A48")
        self.create_line(0, y + 1, w, y + 1, fill=CYAN_DIM)

    def _tick(self) -> None:
        self._phase += 0.35
        self._scan += 3
        self._redraw()
        self.after(40, self._tick)


class GlowCard(ctk.CTkFrame):
    """Panel with a pulsing cyan border."""

    def __init__(self, master, title: str = "", **kwargs):
        kwargs.setdefault("fg_color", BG_PANEL)
        kwargs.setdefault("corner_radius", 14)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", CYAN_DIM)
        super().__init__(master, **kwargs)
        self._pulse_i = 0
        self._pulse_colors = [CYAN_DEEP, CYAN_DIM, CYAN, CYAN_DIM, CYAN_DEEP]
        self._alive = True
        if title:
            head = ctk.CTkFrame(self, fg_color="transparent")
            head.pack(fill="x", padx=14, pady=(12, 4))
            ctk.CTkLabel(
                head,
                text=f"▸ {title}",
                font=mono(12, "bold"),
                text_color=CYAN_GLOW,
                anchor="w",
            ).pack(side="left")
            self._dot = ctk.CTkLabel(head, text="●", font=mono(10), text_color=CYAN_DIM)
            self._dot.pack(side="right")
        else:
            self._dot = None
        self.after(120, self._pulse)

    def _pulse(self) -> None:
        if not self._alive:
            return
        color = self._pulse_colors[self._pulse_i % len(self._pulse_colors)]
        try:
            self.configure(border_color=color)
            if self._dot is not None:
                self._dot.configure(text_color=color)
        except tk.TclError:
            return
        self._pulse_i += 1
        self.after(180, self._pulse)

    def destroy(self) -> None:
        self._alive = False
        super().destroy()


class PathRow(ctk.CTkFrame):
    def __init__(
        self,
        master,
        label: str,
        browse: Callable[[], None],
        placeholder: str = "",
        on_change: Optional[Callable[[str], None]] = None,
        **kwargs,
    ):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(1, weight=1)
        self._on_change = on_change
        ctk.CTkLabel(
            self, text=label.upper(), width=96, anchor="w", font=mono(10), text_color=TEXT_MUTED
        ).grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.var = ctk.StringVar()
        if on_change:
            self.var.trace_add("write", lambda *_: on_change(self.var.get().strip()))
        self.entry = ctk.CTkEntry(
            self,
            textvariable=self.var,
            placeholder_text=placeholder,
            height=34,
            fg_color=BG_INPUT,
            border_color=CYAN_DIM,
            font=mono(11),
        )
        self.entry.grid(row=0, column=1, sticky="ew")
        ctk.CTkButton(
            self,
            text="◉ BROWSE",
            width=100,
            height=34,
            font=mono(10, "bold"),
            command=browse,
            fg_color=CYAN_DEEP,
            hover_color=CYAN,
            border_width=1,
            border_color=CYAN_DIM,
        ).grid(row=0, column=2, padx=(8, 0))

    def get(self) -> str:
        return self.var.get().strip()

    def set(self, value: str) -> None:
        self.var.set(value)


class EncryptionPanel(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=BG_PANEL_2, corner_radius=10, border_width=1, border_color=CYAN_DEEP, **kwargs)
        self.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            self, text="ENCRYPTION // AES-256-GCM", font=mono(10, "bold"), text_color=CYAN_SOFT, anchor="w"
        ).grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 4))
        self.mode = ctk.StringVar(value="None")
        self.seg = ctk.CTkSegmentedButton(
            self,
            values=["None", "Password", "Key file"],
            variable=self.mode,
            command=self._on_mode,
            height=28,
            font=mono(10),
            selected_color=CYAN,
            selected_hover_color=CYAN_BRIGHT,
            unselected_color=BG_INPUT,
            unselected_hover_color=CYAN_DEEP,
        )
        self.seg.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 6))
        self.password = ctk.CTkEntry(
            self, placeholder_text="password", show="•", height=32, fg_color=BG_INPUT, font=mono(11)
        )
        self.key_row = PathRow(self, "Key", self._browse_key, placeholder="file.key")
        self._spacer = ctk.CTkFrame(self, height=4, fg_color="transparent")
        self._on_mode("None")

    def _browse_key(self) -> None:
        path = filedialog.askopenfilename(
            title="Select key file",
            filetypes=[("Key files", "*.key"), ("All files", "*.*")],
        )
        if path:
            self.key_row.set(path)

    def _on_mode(self, value: str) -> None:
        self.password.grid_forget()
        self.key_row.grid_forget()
        self._spacer.grid_forget()
        if value == "Password":
            self.password.grid(row=2, column=0, sticky="ew", padx=12, pady=(0, 10))
        elif value == "Key file":
            self.key_row.grid(row=2, column=0, sticky="ew", padx=12, pady=(0, 10))
        else:
            self._spacer.grid(row=2, column=0, pady=(0, 6))

    def cli_args(self) -> list[str]:
        mode = self.mode.get()
        if mode == "Password":
            pw = self.password.get()
            if not pw:
                raise ValueError("Enter a password, or switch encryption to None.")
            return [f"--password={pw}"]
        if mode == "Key file":
            key = self.key_row.get()
            if not key:
                raise ValueError("Choose a key file, or switch encryption to None.")
            return [f"--key={key}"]
        return []


class CoverPreview(ctk.CTkFrame):
    """Live cover / polyglot preview — identical widget on every tool screen."""

    PREVIEW_W = 340
    PREVIEW_H = 280

    def __init__(self, master, caption: str = "COVER SIGNAL", **kwargs):
        super().__init__(
            master,
            fg_color=BG_PREVIEW,
            corner_radius=12,
            border_width=1,
            border_color=CYAN_DIM,
            width=self.PREVIEW_W + 28,
            **kwargs,
        )
        self.grid_propagate(False)
        self._path: Optional[str] = None
        self._pil: Optional[Image.Image] = None
        self._ctk_image: Optional[ctk.CTkImage] = None
        self._photo: Optional[ImageTk.PhotoImage] = None
        self._scan_y = 0
        self._has_image = False

        ctk.CTkLabel(
            self, text=f"◈ {caption}", font=mono(11, "bold"), text_color=CYAN_GLOW, anchor="w"
        ).pack(fill="x", padx=12, pady=(10, 4))

        stage_wrap = ctk.CTkFrame(
            self, fg_color=BG_VOID, corner_radius=8, border_width=1, border_color=CYAN_DEEP,
            width=self.PREVIEW_W, height=self.PREVIEW_H,
        )
        stage_wrap.pack(padx=12, pady=(0, 8))
        stage_wrap.pack_propagate(False)

        self.stage = tk.Canvas(
            stage_wrap,
            width=self.PREVIEW_W,
            height=self.PREVIEW_H,
            bg=BG_VOID,
            highlightthickness=0,
            bd=0,
        )
        self.stage.pack(fill="both", expand=True)

        self.meta = ctk.CTkLabel(
            self,
            text="NO SIGNAL  //  await cover file",
            font=mono(10),
            text_color=TEXT_DIM,
            anchor="w",
            justify="left",
            wraplength=self.PREVIEW_W,
        )
        self.meta.pack(fill="x", padx=12, pady=(0, 12))
        self.clear()
        self.after(50, self._animate_scan)

    def clear(self, message: str = "NO SIGNAL  //  await cover file") -> None:
        self._path = None
        self._pil = None
        self._ctk_image = None
        self._photo = None
        self._has_image = False
        self.stage.delete("all")
        self._draw_empty()
        self.meta.configure(text=message, text_color=TEXT_DIM)

    def _draw_empty(self) -> None:
        w, h = self.PREVIEW_W, self.PREVIEW_H
        self.stage.configure(bg=BG_VOID)
        self.stage.delete("all")
        for i in range(0, w, 16):
            self.stage.create_line(i, 0, i, h, fill="#0A1820")
        for i in range(0, h, 16):
            self.stage.create_line(0, i, w, i, fill="#0A1820")
        self.stage.create_text(w // 2, h // 2 - 8, text="∅", fill=CYAN_DIM, font=("Courier New", 36))
        self.stage.create_text(
            w // 2, h // 2 + 28, text="AWAITING COVER", fill=TEXT_DIM, font=("Courier New", 10)
        )

    def _animate_scan(self) -> None:
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        self.stage.delete("scan")
        y = self._scan_y % (self.PREVIEW_H + 20) - 10
        self.stage.create_line(0, y, self.PREVIEW_W, y, fill=CYAN_DIM, tags="scan")
        self._scan_y += 4
        self.after(45, self._animate_scan)

    def show_path(self, path: str, *, force: bool = False) -> None:
        path = (path or "").strip()
        if not path:
            self.clear()
            return
        if not force and path == self._path and self._has_image:
            return
        self._path = path
        if not os.path.isfile(path):
            self._has_image = False
            self._ctk_image = None
            self._photo = None
            self._draw_badge("?", "FILE NOT FOUND", path)
            self.meta.configure(text=f"MISSING  //  {os.path.basename(path)}", text_color=DANGER)
            return

        ext = os.path.splitext(path)[1].lower()
        size = os.path.getsize(path)
        name = os.path.basename(path)

        if ext in IMAGE_EXTS:
            try:
                self._show_image(path, name, size, ext)
                return
            except Exception as exc:  # noqa: BLE001
                self._draw_badge(ext.lstrip(".").upper() or "IMG", f"DECODE FAIL: {exc}", path)
                self.meta.configure(
                    text=f"{name}\n{human_size(size)}  ·  {ext or 'bin'}",
                    text_color=WARN,
                )
                return

        label = ext.lstrip(".").upper() or "BIN"
        self._draw_badge(label, "NON-IMAGE COVER", path)
        self.meta.configure(
            text=f"{name}\n{human_size(size)}  ·  {label}  ·  format badge",
            text_color=TEXT_MUTED,
        )

    def _compose_letterbox(self, img: Image.Image) -> Image.Image:
        img = img.convert("RGBA")
        iw, ih = img.size
        scale = min(self.PREVIEW_W / iw, self.PREVIEW_H / ih, 1.0)
        nw, nh = max(1, int(iw * scale)), max(1, int(ih * scale))
        img = img.resize((nw, nh), Image.Resampling.LANCZOS)
        canvas_img = Image.new("RGBA", (self.PREVIEW_W, self.PREVIEW_H), (5, 10, 14, 255))
        ox, oy = (self.PREVIEW_W - nw) // 2, (self.PREVIEW_H - nh) // 2
        canvas_img.paste(img, (ox, oy), img)
        draw = ImageDraw.Draw(canvas_img)
        draw.rectangle([0, 0, self.PREVIEW_W - 1, self.PREVIEW_H - 1], outline=(14, 116, 144, 200))
        draw.rectangle([2, 2, self.PREVIEW_W - 3, self.PREVIEW_H - 3], outline=(6, 182, 212, 80))
        return canvas_img

    def _show_image(self, path: str, name: str, size: int, ext: str) -> None:
        raw = Image.open(path)
        iw, ih = raw.size
        composed = self._compose_letterbox(raw)
        self._pil = composed
        self._photo = ImageTk.PhotoImage(composed)
        self.stage.delete("all")
        self.stage.create_image(0, 0, anchor="nw", image=self._photo, tags="cover")
        self._has_image = True
        self.meta.configure(
            text=f"{name}\n{iw}×{ih}px  ·  {human_size(size)}  ·  {ext.lstrip('.').upper()}",
            text_color=CYAN_SOFT,
        )

    def _draw_badge(self, code: str, subtitle: str, path: str) -> None:
        self._has_image = False
        self._ctk_image = None
        self._photo = None
        w, h = self.PREVIEW_W, self.PREVIEW_H
        self.stage.delete("all")
        self.stage.configure(bg=BG_VOID)
        for i in range(0, w, 20):
            self.stage.create_line(i, 0, i, h, fill="#0A1820")
        for i in range(0, h, 20):
            self.stage.create_line(0, i, w, i, fill="#0A1820")
        self.stage.create_rectangle(40, 70, w - 40, h - 70, outline=CYAN, width=2)
        self.stage.create_text(
            w // 2, h // 2 - 18, text=code[:8], fill=CYAN_GLOW, font=("Courier New", 28, "bold")
        )
        self.stage.create_text(
            w // 2, h // 2 + 18, text=subtitle, fill=TEXT_MUTED, font=("Courier New", 9)
        )
        self.stage.create_text(
            w // 2, h - 28, text=os.path.basename(path)[:40], fill=TEXT_DIM, font=("Courier New", 8)
        )

    def flash_ok(self) -> None:
        self.configure(border_color=SUCCESS)

        def restore() -> None:
            try:
                self.configure(border_color=CYAN_DIM)
            except tk.TclError:
                pass

        self.after(700, restore)


class ToolScreen(ctk.CTkFrame):
    """Shared layout used by every module: scrollable controls + fixed cover preview."""

    PREVIEW_COL_W = 380

    def __init__(self, master, title: str, blurb: str, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=0, minsize=self.PREVIEW_COL_W)
        self.grid_rowconfigure(1, weight=1)

        head = ctk.CTkFrame(self, fg_color="transparent")
        head.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        ctk.CTkLabel(head, text=title.upper(), font=mono(18, "bold"), text_color=TEXT).pack(
            side="left"
        )
        ctk.CTkLabel(head, text=f"  //  {blurb}", font=mono(11), text_color=TEXT_MUTED).pack(
            side="left", padx=(4, 0)
        )

        self.controls = GlowCard(self, title="CONTROLS")
        self.controls.grid(row=1, column=0, sticky="nsew", padx=(0, 10))
        # Scrollable body keeps Pack/Chat from crushing the shared preview column.
        self.body = ctk.CTkScrollableFrame(
            self.controls, fg_color="transparent", corner_radius=0
        )
        self.body.pack(fill="both", expand=True, padx=8, pady=(0, 10))
        self.body.grid_columnconfigure(0, weight=1)

        self.preview_card = GlowCard(self, title="PREVIEW")
        self.preview_card.grid(row=1, column=1, sticky="nsew")
        self.preview_card.grid_propagate(False)
        self.preview_card.configure(width=self.PREVIEW_COL_W)
        self.preview = CoverPreview(self.preview_card, caption="COVER SIGNAL")
        self.preview.pack(fill="both", expand=True, padx=10, pady=(0, 10))


# ── main application ────────────────────────────────────────────────────
class PolyZipApp(ctk.CTk):
    NAV = ("Pack", "Extract", "Detect", "Chat")

    def __init__(self):
        super().__init__()
        self.title("PolyZip // CYBER")
        self.geometry("1200x820")
        self.minsize(1020, 720)
        self.configure(fg_color=BG_MAIN)

        self._busy = False
        self._log_q: queue.Queue[tuple[str, object]] = queue.Queue()
        self._runner = PolyRunner(self._enqueue_line, self._enqueue_done)
        self._views: dict[str, ToolScreen] = {}
        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        self._payload_files: list[str] = []
        self._boot_i = 0
        self._status_pulse = 0

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._backdrop = CyberBackdrop(self)
        self._backdrop.place(relx=0, rely=0, relwidth=1, relheight=1)

        self._shell = ctk.CTkFrame(self, fg_color="transparent")
        self._shell.place(relx=0, rely=0, relwidth=1, relheight=1)
        self._shell.grid_columnconfigure(1, weight=1)
        self._shell.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_main()
        self._show("Pack")
        self.after(80, self._drain_queue)
        self.after(60, self._boot_sequence)
        self.after(400, self._pulse_status)

        if not os.path.isfile(POLY_SCRIPT):
            messagebox.showerror("PolyZip", f"Cannot find poly.py next to the GUI:\n{POLY_SCRIPT}")

    # ── chrome ──────────────────────────────────────────────────────────
    def _build_sidebar(self) -> None:
        side = ctk.CTkFrame(
            self._shell, width=210, corner_radius=0, fg_color=BG_SIDE, border_width=0
        )
        side.grid(row=0, column=0, sticky="nsw")
        side.grid_propagate(False)
        side.grid_rowconfigure(7, weight=1)

        brand = ctk.CTkFrame(side, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=16, pady=(26, 4))
        self._brand = ctk.CTkLabel(
            brand, text="POLYZIP", font=mono(22, "bold"), text_color=CYAN_GLOW
        )
        self._brand.pack(anchor="w")
        ctk.CTkLabel(
            brand, text="ghost_in_the_file.exe", font=mono(10), text_color=TEXT_DIM
        ).pack(anchor="w", pady=(2, 0))

        self._accent = ctk.CTkFrame(side, height=2, fg_color=CYAN, corner_radius=0)
        self._accent.grid(row=1, column=0, sticky="ew", padx=16, pady=(10, 16))

        ctk.CTkLabel(
            side, text="MODULES", font=mono(9), text_color=TEXT_DIM, anchor="w"
        ).grid(row=2, column=0, sticky="ew", padx=18, pady=(0, 6))

        for i, name in enumerate(self.NAV, start=3):
            btn = ctk.CTkButton(
                side,
                text=f"  {name.upper()}",
                height=42,
                corner_radius=8,
                anchor="w",
                font=mono(12, "bold"),
                fg_color="transparent",
                hover_color=CYAN_DEEP,
                text_color=TEXT,
                border_width=1,
                border_color=BG_SIDE,
                command=lambda n=name: self._show(n),
            )
            btn.grid(row=i, column=0, sticky="ew", padx=12, pady=3)
            self._nav_buttons[name] = btn

        foot = ctk.CTkFrame(side, fg_color="transparent")
        foot.grid(row=8, column=0, sticky="sew", padx=16, pady=16)
        self._link = ctk.CTkLabel(foot, text="LINK: IDLE", font=mono(9), text_color=TEXT_DIM)
        self._link.pack(anchor="w")
        ctk.CTkLabel(foot, text="v2.1.6  ·  GUI/CYBER", font=mono(9), text_color=TEXT_DIM).pack(
            anchor="w", pady=(4, 0)
        )

    def _build_main(self) -> None:
        main = ctk.CTkFrame(self._shell, fg_color="transparent", corner_radius=0)
        main.grid(row=0, column=1, sticky="nsew", padx=18, pady=14)
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(0, weight=1)

        self.content = ctk.CTkFrame(main, fg_color="transparent")
        self.content.grid(row=0, column=0, sticky="nsew")
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)

        self._views["Pack"] = self._make_pack()
        self._views["Extract"] = self._make_extract()
        self._views["Detect"] = self._make_detect()
        self._views["Chat"] = self._make_chat()

        log_wrap = ctk.CTkFrame(
            main,
            fg_color=BG_PANEL,
            corner_radius=12,
            border_width=1,
            border_color=CYAN_DEEP,
            height=150,
        )
        log_wrap.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        log_wrap.grid_propagate(False)
        log_wrap.grid_columnconfigure(0, weight=1)
        log_wrap.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(log_wrap, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=12, pady=(8, 2))
        ctk.CTkLabel(
            top, text="▸ ACTIVITY STREAM", font=mono(11, "bold"), text_color=CYAN_GLOW
        ).pack(side="left")
        self._busy_bar = ctk.CTkProgressBar(
            top, width=120, height=6, progress_color=CYAN_GLOW, fg_color=BG_INPUT
        )
        self._busy_bar.set(0)
        self._busy_bar.pack(side="left", padx=12)
        ctk.CTkButton(
            top,
            text="CLR",
            width=50,
            height=24,
            font=mono(10, "bold"),
            fg_color=CYAN_DEEP,
            hover_color=CYAN,
            command=self._clear_log,
        ).pack(side="right")

        self.log = ctk.CTkTextbox(
            log_wrap,
            font=mono(11),
            fg_color=BG_VOID,
            text_color=CYAN_SOFT,
            wrap="word",
            border_width=0,
        )
        self.log.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 10))
        self.log.insert("end", "> boot sequence online\n> modules armed — select a tool\n")
        self.log.configure(state="disabled")

        self.status = ctk.CTkLabel(
            main, text="STATUS // IDLE", anchor="w", text_color=TEXT_DIM, font=mono(10)
        )
        self.status.grid(row=2, column=0, sticky="ew", pady=(6, 0))

    # ── shared action button ────────────────────────────────────────────
    def _action_button(self, master, text: str, command: Callable[[], None]) -> ctk.CTkButton:
        return ctk.CTkButton(
            master,
            text=text,
            height=42,
            font=mono(13, "bold"),
            fg_color=CYAN,
            hover_color=CYAN_BRIGHT,
            border_width=1,
            border_color=CYAN_SOFT,
            command=command,
        )

    # ── views (consistent ToolScreen shells) ────────────────────────────
    def _make_pack(self) -> ToolScreen:
        screen = ToolScreen(
            self.content,
            "Pack",
            "embed payload into a living cover",
        )
        body = screen.body

        self.pack_cover = PathRow(
            body,
            "Cover",
            self._browse_pack_cover,
            "cover.png / .jpg / .pdf / …",
            on_change=lambda p: self._set_preview("Pack", p),
        )
        self.pack_cover.grid(row=0, column=0, sticky="ew", pady=4)

        payload_box = ctk.CTkFrame(body, fg_color="transparent")
        payload_box.grid(row=1, column=0, sticky="ew", pady=4)
        payload_box.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(
            payload_box, text="PAYLOAD", width=96, anchor="w", font=mono(10), text_color=TEXT_MUTED
        ).grid(row=0, column=0, sticky="nw", padx=(0, 8))
        self.payload_list = ctk.CTkTextbox(
            payload_box, height=78, fg_color=BG_INPUT, text_color=TEXT, font=mono(10), wrap="none"
        )
        self.payload_list.grid(row=0, column=1, sticky="ew")
        self.payload_list.insert("end", "no files selected")
        self.payload_list.configure(state="disabled")
        btns = ctk.CTkFrame(payload_box, fg_color="transparent")
        btns.grid(row=0, column=2, sticky="n", padx=(8, 0))
        ctk.CTkButton(
            btns, text="ADD", width=80, height=28, font=mono(10, "bold"),
            fg_color=CYAN_DEEP, hover_color=CYAN, command=self._add_payload,
        ).pack(pady=(0, 6))
        ctk.CTkButton(
            btns, text="CLR", width=80, height=28, font=mono(10, "bold"),
            fg_color=CYAN_DEEP, hover_color=CYAN, command=self._clear_payload,
        ).pack()

        self.pack_output = PathRow(body, "Output", self._browse_pack_output, "output.png")
        self.pack_output.grid(row=2, column=0, sticky="ew", pady=4)

        self.pack_crypto = EncryptionPanel(body)
        self.pack_crypto.grid(row=3, column=0, sticky="ew", pady=(8, 6))

        self._action_button(body, "⚡  PACK FILES", self._do_pack).grid(
            row=4, column=0, sticky="ew", pady=(8, 4)
        )
        return screen

    def _make_extract(self) -> ToolScreen:
        screen = ToolScreen(
            self.content,
            "Extract",
            "pull hidden members from a polyglot",
        )
        body = screen.body
        self.extract_input = PathRow(
            body,
            "Polyglot",
            self._browse_extract_input,
            "polyglot.png",
            on_change=lambda p: self._set_preview("Extract", p),
        )
        self.extract_input.grid(row=0, column=0, sticky="ew", pady=4)
        self.extract_output = PathRow(
            body, "Out dir", self._browse_extract_dir, "optional — defaults beside input"
        )
        self.extract_output.grid(row=1, column=0, sticky="ew", pady=4)
        self.extract_crypto = EncryptionPanel(body)
        self.extract_crypto.grid(row=2, column=0, sticky="ew", pady=(8, 6))
        self._action_button(body, "⚡  EXTRACT FILES", self._do_extract).grid(
            row=3, column=0, sticky="ew", pady=(8, 4)
        )
        screen.preview.meta.configure(text="NO SIGNAL  //  await polyglot file")
        return screen

    def _make_detect(self) -> ToolScreen:
        screen = ToolScreen(
            self.content,
            "Detect",
            "scan for embedded ZIP signatures",
        )
        body = screen.body
        self.detect_target = PathRow(
            body,
            "Target",
            self._browse_detect_target,
            "file to analyze",
            on_change=lambda p: self._set_preview("Detect", p),
        )
        self.detect_target.grid(row=0, column=0, sticky="ew", pady=4)
        self.detect_folder = PathRow(
            body, "Folder", self._browse_detect_folder, "scan all supported files here"
        )
        self.detect_folder.grid(row=1, column=0, sticky="ew", pady=4)

        actions = ctk.CTkFrame(body, fg_color="transparent")
        actions.grid(row=2, column=0, sticky="ew", pady=(12, 4))
        actions.grid_columnconfigure((0, 1), weight=1)
        self._action_button(actions, "⚡  DETECT FILE", self._do_detect_file).grid(
            row=0, column=0, sticky="ew", padx=(0, 6)
        )
        ctk.CTkButton(
            actions,
            text="⚡  SCAN FOLDER",
            height=42,
            font=mono(13, "bold"),
            fg_color=CYAN_DEEP,
            hover_color=CYAN,
            border_width=1,
            border_color=CYAN_DIM,
            command=self._do_detect_folder,
        ).grid(row=0, column=1, sticky="ew", padx=(6, 0))

        tip = ctk.CTkLabel(
            body,
            text="tip // preview mirrors the selected target so you can confirm the cover still reads as itself",
            font=mono(9),
            text_color=TEXT_DIM,
            wraplength=420,
            justify="left",
            anchor="w",
        )
        tip.grid(row=3, column=0, sticky="ew", pady=(10, 4))
        return screen

    def _make_chat(self) -> ToolScreen:
        screen = ToolScreen(
            self.content,
            "Chat",
            "hidden logs inside any supported cover",
        )
        body = screen.body

        self.chat_action = ctk.CTkSegmentedButton(
            body,
            values=["Create", "Add", "Read", "Export"],
            height=30,
            font=mono(10),
            selected_color=CYAN,
            selected_hover_color=CYAN_BRIGHT,
            unselected_color=BG_INPUT,
            unselected_hover_color=CYAN_DEEP,
            command=self._on_chat_mode,
        )
        self.chat_action.set("Create")
        self.chat_action.grid(row=0, column=0, sticky="ew", pady=(0, 6))

        self.chat_cover = PathRow(
            body,
            "Cover",
            self._browse_chat_cover,
            "cover image / file",
            on_change=lambda p: self._chat_update_preview(),
        )
        self.chat_cover.grid(row=1, column=0, sticky="ew", pady=3)
        self.chat_file = PathRow(
            body,
            "Chat",
            self._browse_chat_file,
            "existing hidden chat",
            on_change=lambda p: self._chat_update_preview(),
        )
        self.chat_file.grid(row=2, column=0, sticky="ew", pady=3)
        self.chat_output = PathRow(body, "Output", self._browse_chat_output, "output path")
        self.chat_output.grid(row=3, column=0, sticky="ew", pady=3)

        meta = ctk.CTkFrame(body, fg_color="transparent")
        meta.grid(row=4, column=0, sticky="ew", pady=3)
        meta.grid_columnconfigure(1, weight=1)
        meta.grid_columnconfigure(3, weight=1)
        ctk.CTkLabel(meta, text="TITLE", width=70, anchor="w", font=mono(10), text_color=TEXT_MUTED).grid(
            row=0, column=0, sticky="w", padx=(0, 6)
        )
        self.chat_title = ctk.CTkEntry(meta, placeholder_text="Chat Log", height=30, fg_color=BG_INPUT, font=mono(11))
        self.chat_title.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        ctk.CTkLabel(meta, text="SENDER", width=70, anchor="w", font=mono(10), text_color=TEXT_MUTED).grid(
            row=0, column=2, sticky="w", padx=(0, 6)
        )
        self.chat_sender = ctk.CTkEntry(meta, placeholder_text="Alice", height=30, fg_color=BG_INPUT, font=mono(11))
        self.chat_sender.grid(row=0, column=3, sticky="ew")

        ctk.CTkLabel(meta, text="MSG", width=70, anchor="w", font=mono(10), text_color=TEXT_MUTED).grid(
            row=1, column=0, sticky="nw", padx=(0, 6), pady=(6, 0)
        )
        self.chat_message = ctk.CTkTextbox(meta, height=44, fg_color=BG_INPUT, text_color=TEXT, font=mono(11))
        self.chat_message.grid(row=1, column=1, columnspan=3, sticky="ew", pady=(6, 0))

        fmt = ctk.CTkFrame(body, fg_color="transparent")
        fmt.grid(row=5, column=0, sticky="ew", pady=4)
        ctk.CTkLabel(fmt, text="READ FMT", width=96, anchor="w", font=mono(10), text_color=TEXT_MUTED).pack(
            side="left", padx=(0, 8)
        )
        self.chat_format = ctk.CTkOptionMenu(
            fmt, values=["terminal", "json", "html"], width=140, height=28, font=mono(10),
            fg_color=CYAN_DEEP, button_color=CYAN, button_hover_color=CYAN_BRIGHT,
        )
        self.chat_format.set("terminal")
        self.chat_format.pack(side="left")

        self.chat_crypto = EncryptionPanel(body)
        self.chat_crypto.grid(row=6, column=0, sticky="ew", pady=(6, 4))
        self._action_button(body, "⚡  RUN CHAT ACTION", self._do_chat).grid(
            row=7, column=0, sticky="ew", pady=(6, 2)
        )
        self._chat_screen = screen
        return screen

    def _set_preview(self, view: str, path: str, *, force: bool = False) -> None:
        """Same preview hook used by Pack / Extract / Detect / Chat."""
        screen = self._views.get(view)
        if screen is None:
            return
        screen.preview.show_path(path, force=force)

    def _chat_preview_path(self) -> str:
        """Create uses cover; Add/Read/Export prefer the chat polyglot, else cover."""
        mode = self.chat_action.get()
        if mode == "Create":
            return self.chat_cover.get()
        return self.chat_file.get() or self.chat_cover.get()

    def _chat_update_preview(self, *_args) -> None:
        self._set_preview("Chat", self._chat_preview_path(), force=True)

    def _on_chat_mode(self, value: str) -> None:
        self._chat_update_preview()

    def _sync_active_preview(self, name: str) -> None:
        """Re-push the active file into the shared preview when switching modules."""
        if name == "Pack":
            self._set_preview("Pack", self.pack_cover.get(), force=True)
        elif name == "Extract":
            self._set_preview("Extract", self.extract_input.get(), force=True)
        elif name == "Detect":
            self._set_preview("Detect", self.detect_target.get(), force=True)
        elif name == "Chat":
            self._chat_update_preview()

    # ── navigation / animation ──────────────────────────────────────────
    def _show(self, name: str) -> None:
        for key, view in self._views.items():
            if key == name:
                view.grid(row=0, column=0, sticky="nsew")
            else:
                view.grid_forget()
        for key, btn in self._nav_buttons.items():
            if key == name:
                btn.configure(
                    fg_color=CYAN_DIM,
                    hover_color=CYAN,
                    text_color=CYAN_SOFT,
                    border_color=CYAN,
                    text=f"▶ {key.upper()}",
                )
            else:
                btn.configure(
                    fg_color="transparent",
                    hover_color=CYAN_DEEP,
                    text_color=TEXT,
                    border_color=BG_SIDE,
                    text=f"  {key.upper()}",
                )
        self._sync_active_preview(name)
        self._flash_transition(name)

    def _flash_transition(self, name: str) -> None:
        self._append_log(f"> module::{name.lower()} engaged")
        self._brand.configure(text_color=CYAN_SOFT)

        def restore() -> None:
            try:
                self._brand.configure(text_color=CYAN_GLOW)
            except tk.TclError:
                pass

        self.after(220, restore)

    def _boot_sequence(self) -> None:
        frames = ["POLYZIP", "P0LYZ1P", "POLYZIP", "PØLYZIP", "POLYZIP"]
        self._brand.configure(text=frames[self._boot_i % len(frames)])
        self._boot_i += 1
        if self._boot_i < 10:
            self.after(90, self._boot_sequence)
        else:
            self._brand.configure(text="POLYZIP")

    def _pulse_status(self) -> None:
        try:
            if self._busy:
                self._status_pulse = (self._status_pulse + 1) % 4
                dots = "." * (self._status_pulse + 1)
                self.status.configure(text=f"STATUS // RUNNING{dots}", text_color=CYAN_GLOW)
                self._link.configure(text="LINK: ACTIVE", text_color=SUCCESS)
                val = self._busy_bar.get()
                self._busy_bar.set(0.15 if val > 0.9 else val + 0.07)
            else:
                self._busy_bar.set(0)
                self._link.configure(text="LINK: IDLE", text_color=TEXT_DIM)
        except tk.TclError:
            return
        self.after(280, self._pulse_status)

    # ── file pickers ────────────────────────────────────────────────────
    def _browse_pack_cover(self) -> None:
        path = filedialog.askopenfilename(title="Select cover file")
        if path:
            self.pack_cover.set(path)
            self._set_preview("Pack", path, force=True)
            base, ext = os.path.splitext(path)
            if not self.pack_output.get():
                self.pack_output.set(f"{base}_poly{ext}")

    def _browse_pack_output(self) -> None:
        path = filedialog.asksaveasfilename(title="Save polyglot as")
        if path:
            self.pack_output.set(path)

    def _add_payload(self) -> None:
        paths = filedialog.askopenfilenames(title="Select payload files")
        if not paths:
            return
        for p in paths:
            if p not in self._payload_files:
                self._payload_files.append(p)
        self._refresh_payload_list()

    def _clear_payload(self) -> None:
        self._payload_files.clear()
        self._refresh_payload_list()

    def _refresh_payload_list(self) -> None:
        self.payload_list.configure(state="normal")
        self.payload_list.delete("1.0", "end")
        if not self._payload_files:
            self.payload_list.insert("end", "no files selected")
        else:
            self.payload_list.insert("end", "\n".join(self._payload_files))
        self.payload_list.configure(state="disabled")

    def _browse_extract_input(self) -> None:
        path = filedialog.askopenfilename(title="Select polyglot file")
        if path:
            self.extract_input.set(path)
            self._set_preview("Extract", path, force=True)

    def _browse_extract_dir(self) -> None:
        path = filedialog.askdirectory(title="Select output directory")
        if path:
            self.extract_output.set(path)

    def _browse_detect_target(self) -> None:
        path = filedialog.askopenfilename(title="Select file to analyze")
        if path:
            self.detect_target.set(path)
            self._set_preview("Detect", path, force=True)

    def _browse_detect_folder(self) -> None:
        path = filedialog.askdirectory(title="Select folder to scan")
        if path:
            self.detect_folder.set(path)

    def _browse_chat_cover(self) -> None:
        path = filedialog.askopenfilename(title="Select cover file")
        if path:
            self.chat_cover.set(path)
            self._chat_update_preview()

    def _browse_chat_file(self) -> None:
        path = filedialog.askopenfilename(title="Select chat polyglot")
        if path:
            self.chat_file.set(path)
            self._chat_update_preview()

    def _browse_chat_output(self) -> None:
        path = filedialog.asksaveasfilename(title="Select output path")
        if path:
            self.chat_output.set(path)

    # ── actions ─────────────────────────────────────────────────────────
    def _do_pack(self) -> None:
        cover = self.pack_cover.get()
        out = self.pack_output.get()
        if not cover or not out:
            messagebox.showwarning("Pack", "Cover file and output path are required.")
            return
        if not self._payload_files:
            messagebox.showwarning("Pack", "Add at least one payload file.")
            return
        try:
            crypto = self.pack_crypto.cli_args()
        except ValueError as exc:
            messagebox.showwarning("Pack", str(exc))
            return
        self._pending_preview_refresh = ("Pack", out)
        self._start(["pack", cover, *self._payload_files, out, *crypto])

    def _do_extract(self) -> None:
        src = self.extract_input.get()
        if not src:
            messagebox.showwarning("Extract", "Select a polyglot file.")
            return
        try:
            crypto = self.extract_crypto.cli_args()
        except ValueError as exc:
            messagebox.showwarning("Extract", str(exc))
            return
        args = ["extract", src]
        out = self.extract_output.get()
        if out:
            args.append(out)
        args.extend(crypto)
        self._pending_preview_refresh = ("Extract", src)
        self._start(args)

    def _do_detect_file(self) -> None:
        target = self.detect_target.get()
        if not target:
            messagebox.showwarning("Detect", "Select a file to analyze.")
            return
        self._pending_preview_refresh = ("Detect", target)
        self._start(["detect", target], cwd=os.path.dirname(target) or SCRIPT_DIR)

    def _do_detect_folder(self) -> None:
        folder = self.detect_folder.get()
        if not folder:
            messagebox.showwarning("Detect", "Select a folder to scan.")
            return
        self._pending_preview_refresh = None
        self._start(["detect"], cwd=folder)

    def _do_chat(self) -> None:
        action = self.chat_action.get().lower()
        try:
            crypto = self.chat_crypto.cli_args()
        except ValueError as exc:
            messagebox.showwarning("Chat", str(exc))
            return

        if action == "create":
            cover = self.chat_cover.get()
            out = self.chat_output.get()
            if not cover or not out:
                messagebox.showwarning("Chat", "Cover and output are required for Create.")
                return
            args = ["chat", "create", cover, out]
            title = self.chat_title.get().strip()
            if title:
                args.append(title)
            args.extend(crypto)
            self._pending_preview_refresh = ("Chat", out)
        elif action == "add":
            chat = self.chat_file.get()
            sender = self.chat_sender.get().strip()
            message = self.chat_message.get("1.0", "end").strip()
            if not chat or not sender or not message:
                messagebox.showwarning("Chat", "Chat file, sender, and message are required.")
                return
            args = ["chat", "add", chat, sender, message]
            out = self.chat_output.get()
            if out:
                args.append(out)
            args.extend(crypto)
            self._pending_preview_refresh = ("Chat", out or chat)
        elif action == "read":
            chat = self.chat_file.get()
            if not chat:
                messagebox.showwarning("Chat", "Select a chat file to read.")
                return
            args = ["chat", "read", chat, f"--format={self.chat_format.get()}", *crypto]
            self._pending_preview_refresh = ("Chat", chat)
        else:
            chat = self.chat_file.get()
            out = self.chat_output.get()
            if not chat or not out:
                messagebox.showwarning("Chat", "Chat file and output are required for Export.")
                return
            args = ["chat", "export", chat, out, *crypto]
            self._pending_preview_refresh = ("Chat", chat)

        self._start(args)

    def _start(self, args: list[str], cwd: Optional[str] = None) -> None:
        if self._busy:
            messagebox.showinfo("PolyZip", "A command is already running.")
            return
        if not os.path.isfile(POLY_SCRIPT):
            messagebox.showerror("PolyZip", f"Missing poly.py at:\n{POLY_SCRIPT}")
            return
        self._busy = True
        self.status.configure(text="STATUS // RUNNING", text_color=CYAN_GLOW)
        self._append_log(f"$ poly.py {' '.join(self._redact(args))}")
        self._runner.run(args, cwd=cwd)

    @staticmethod
    def _redact(args: list[str]) -> list[str]:
        return ["--password=***" if a.startswith("--password=") else a for a in args]

    # ── logging ─────────────────────────────────────────────────────────
    def _enqueue_line(self, line: str) -> None:
        self._log_q.put(("line", line))

    def _enqueue_done(self, code: int) -> None:
        self._log_q.put(("done", code))

    def _drain_queue(self) -> None:
        try:
            while True:
                kind, payload = self._log_q.get_nowait()
                if kind == "line":
                    self._append_log(str(payload))
                elif kind == "done":
                    code = int(payload)
                    self._busy = False
                    if code == 0:
                        self.status.configure(text="STATUS // DONE", text_color=SUCCESS)
                        self._append_log("[✓] operation complete")
                        self._refresh_after_success()
                    else:
                        self.status.configure(text=f"STATUS // EXIT {code}", text_color=DANGER)
                        self._append_log(f"[!] process exited with code {code}")
        except queue.Empty:
            pass
        self.after(80, self._drain_queue)

    def _refresh_after_success(self) -> None:
        pending = getattr(self, "_pending_preview_refresh", None)
        self._pending_preview_refresh = None
        if not pending:
            return
        view, path = pending
        if path and os.path.isfile(path):
            # Force reload so packed/chat polyglots reappear as the cover.
            self._set_preview(view, path, force=True)
            screen = self._views.get(view)
            if screen:
                screen.preview.flash_ok()
            self._append_log(f"> preview refreshed ← {os.path.basename(path)}")

    def _append_log(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")


def main() -> None:
    ctk.set_appearance_mode("dark")
    if os.path.isfile(THEME_PATH):
        ctk.set_default_color_theme(THEME_PATH)
    else:
        ctk.set_default_color_theme("dark-blue")
    app = PolyZipApp()
    app.mainloop()


if __name__ == "__main__":
    main()
