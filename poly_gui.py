#!/usr/bin/env python3
"""
PolyZip GUI — cross-platform desktop front-end for PolyZip.

Wraps pack / extract / detect / chat via the poly.py CLI so the existing
polyglot engine stays the single source of truth.
"""

from __future__ import annotations

import os
import platform
import queue
import re
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
from typing import Callable, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
POLY_SCRIPT = os.path.join(SCRIPT_DIR, "poly.py")
THEME_PATH = os.path.join(SCRIPT_DIR, "gui", "themes", "dark_cyan.json")

# Visual tokens (dark cyan accent)
CYAN = "#0E7490"
CYAN_BRIGHT = "#06B6D4"
CYAN_SOFT = "#22D3EE"
CYAN_DIM = "#164E63"
BG_MAIN = "#0B1419"
BG_SIDE = "#0D181E"
BG_PANEL = "#111C22"
BG_INPUT = "#1A2A33"
TEXT = "#E6F1F4"
TEXT_MUTED = "#8AA3AD"
DANGER = "#F87171"
SUCCESS = "#34D399"

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def ensure_gui_deps() -> None:
    """Install CustomTkinter / Pillow if missing (user site or venv)."""
    missing = []
    for pkg, mod in (("customtkinter", "customtkinter"), ("pillow", "PIL")):
        try:
            __import__(mod)
        except ImportError:
            missing.append(pkg)
    if not missing:
        return
    print(f"[*] Installing GUI dependencies: {', '.join(missing)}")
    subprocess.check_call([sys.executable, "-m", "pip", "install", *missing])


ensure_gui_deps()

import customtkinter as ctk  # noqa: E402


def poly_python() -> str:
    """Prefer the PolyZip managed venv interpreter when available."""
    if platform.system() == "Windows":
        candidate = os.path.join(SCRIPT_DIR, ".poly_venv", "Scripts", "python.exe")
    else:
        candidate = os.path.join(SCRIPT_DIR, ".poly_venv", "bin", "python")
    if os.path.isfile(candidate):
        return candidate
    return sys.executable


class PolyRunner:
    """Run poly.py commands on a worker thread and stream cleaned output."""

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


class PathRow(ctk.CTkFrame):
    """Labeled path entry with browse button."""

    def __init__(
        self,
        master,
        label: str,
        browse: Callable[[], None],
        placeholder: str = "",
        **kwargs,
    ):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(self, text=label, width=110, anchor="w", text_color=TEXT_MUTED).grid(
            row=0, column=0, sticky="w", padx=(0, 8)
        )
        self.var = ctk.StringVar()
        self.entry = ctk.CTkEntry(
            self,
            textvariable=self.var,
            placeholder_text=placeholder,
            height=36,
            fg_color=BG_INPUT,
        )
        self.entry.grid(row=0, column=1, sticky="ew")
        ctk.CTkButton(
            self,
            text="Browse",
            width=90,
            height=36,
            command=browse,
            fg_color=CYAN_DIM,
            hover_color=CYAN,
        ).grid(row=0, column=2, padx=(8, 0))

    def get(self) -> str:
        return self.var.get().strip()

    def set(self, value: str) -> None:
        self.var.set(value)


class EncryptionPanel(ctk.CTkFrame):
    """None / password / key-file encryption controls."""

    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color=BG_PANEL, corner_radius=12, **kwargs)
        self.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            self, text="Encryption", font=ctk.CTkFont(size=13, weight="bold")
        ).grid(row=0, column=0, columnspan=3, sticky="w", padx=14, pady=(10, 4))

        self.mode = ctk.StringVar(value="None")
        self.seg = ctk.CTkSegmentedButton(
            self,
            values=["None", "Password", "Key file"],
            variable=self.mode,
            command=self._on_mode,
            height=30,
        )
        self.seg.grid(row=1, column=0, columnspan=3, sticky="ew", padx=14, pady=(0, 6))

        self.password = ctk.CTkEntry(
            self, placeholder_text="Password", show="•", height=36, fg_color=BG_INPUT
        )
        self.key_row = PathRow(
            self, "Key file", self._browse_key, placeholder="path/to/file.key"
        )
        self._spacer = ctk.CTkFrame(self, height=8, fg_color="transparent")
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
            self.password.grid(row=2, column=0, columnspan=3, sticky="ew", padx=16, pady=(0, 14))
        elif value == "Key file":
            self.key_row.grid(row=2, column=0, columnspan=3, sticky="ew", padx=16, pady=(0, 14))
        else:
            self._spacer.grid(row=2, column=0, pady=(0, 8))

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


class PolyZipApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("PolyZip")
        self.geometry("1100x800")
        self.minsize(920, 680)
        self.configure(fg_color=BG_MAIN)

        self._busy = False
        self._log_q: queue.Queue[tuple[str, object]] = queue.Queue()
        self._runner = PolyRunner(self._enqueue_line, self._enqueue_done)
        self._views: dict[str, ctk.CTkFrame] = {}
        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        self._payload_files: list[str] = []

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_main()
        self._show("Pack")
        self.after(80, self._drain_queue)

        if not os.path.isfile(POLY_SCRIPT):
            messagebox.showerror("PolyZip", f"Cannot find poly.py next to the GUI:\n{POLY_SCRIPT}")

    # ── layout ──────────────────────────────────────────────────────────
    def _build_sidebar(self) -> None:
        side = ctk.CTkFrame(self, width=200, corner_radius=0, fg_color=BG_SIDE)
        side.grid(row=0, column=0, sticky="nsw")
        side.grid_propagate(False)
        side.grid_rowconfigure(6, weight=1)

        brand = ctk.CTkFrame(side, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=18, pady=(28, 8))
        ctk.CTkLabel(
            brand,
            text="PolyZip",
            font=ctk.CTkFont(family="Segoe UI", size=26, weight="bold"),
            text_color=CYAN_SOFT,
        ).pack(anchor="w")
        ctk.CTkLabel(
            brand,
            text="Hide anything in plain sight",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_MUTED,
        ).pack(anchor="w", pady=(2, 0))

        accent = ctk.CTkFrame(side, height=3, fg_color=CYAN, corner_radius=2)
        accent.grid(row=1, column=0, sticky="ew", padx=18, pady=(8, 20))

        for i, name in enumerate(("Pack", "Extract", "Detect", "Chat"), start=2):
            btn = ctk.CTkButton(
                side,
                text=name,
                height=40,
                corner_radius=10,
                anchor="w",
                font=ctk.CTkFont(size=14, weight="bold"),
                fg_color="transparent",
                hover_color=CYAN_DIM,
                text_color=TEXT,
                command=lambda n=name: self._show(n),
            )
            btn.grid(row=i, column=0, sticky="ew", padx=12, pady=4)
            self._nav_buttons[name] = btn

        ctk.CTkLabel(
            side,
            text="v2.1.6  ·  GUI",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_MUTED,
        ).grid(row=7, column=0, sticky="sw", padx=18, pady=18)

    def _build_main(self) -> None:
        main = ctk.CTkFrame(self, fg_color=BG_MAIN, corner_radius=0)
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(1, weight=1)

        self.header = ctk.CTkLabel(
            main,
            text="Pack",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=TEXT,
            anchor="w",
        )
        self.header.grid(row=0, column=0, sticky="ew", padx=28, pady=(24, 8))

        self.content = ctk.CTkFrame(main, fg_color="transparent")
        self.content.grid(row=1, column=0, sticky="nsew", padx=28, pady=(0, 8))
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)

        self._views["Pack"] = self._make_pack_view(self.content)
        self._views["Extract"] = self._make_extract_view(self.content)
        self._views["Detect"] = self._make_detect_view(self.content)
        self._views["Chat"] = self._make_chat_view(self.content)

        log_wrap = ctk.CTkFrame(main, fg_color=BG_PANEL, corner_radius=14, height=160)
        log_wrap.grid(row=2, column=0, sticky="ew", padx=28, pady=(0, 20))
        log_wrap.grid_propagate(False)
        log_wrap.grid_columnconfigure(0, weight=1)
        log_wrap.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(log_wrap, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 4))
        ctk.CTkLabel(
            top, text="Activity", font=ctk.CTkFont(size=13, weight="bold"), text_color=CYAN_SOFT
        ).pack(side="left")
        ctk.CTkButton(
            top,
            text="Clear",
            width=70,
            height=28,
            fg_color=CYAN_DIM,
            hover_color=CYAN,
            command=self._clear_log,
        ).pack(side="right")

        self.log = ctk.CTkTextbox(
            log_wrap,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color=BG_INPUT,
            text_color=TEXT,
            wrap="word",
        )
        self.log.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 14))
        self.log.insert("end", "Ready. Choose a tool from the sidebar.\n")
        self.log.configure(state="disabled")

        self.status = ctk.CTkLabel(
            main, text="Idle", anchor="w", text_color=TEXT_MUTED, font=ctk.CTkFont(size=12)
        )
        self.status.grid(row=3, column=0, sticky="ew", padx=28, pady=(0, 12))

    # ── views ───────────────────────────────────────────────────────────
    def _make_pack_view(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid_columnconfigure(0, weight=1)

        card = ctk.CTkFrame(frame, fg_color=BG_PANEL, corner_radius=14)
        card.grid(row=0, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            card,
            text="Embed files into a cover format. The result opens normally and as a ZIP.",
            text_color=TEXT_MUTED,
            wraplength=700,
            justify="left",
        ).grid(row=0, column=0, sticky="w", padx=18, pady=(16, 12))

        self.pack_cover = PathRow(card, "Cover file", self._browse_pack_cover, "cover.png / .jpg / .pdf / …")
        self.pack_cover.grid(row=1, column=0, sticky="ew", padx=18, pady=6)

        payload_box = ctk.CTkFrame(card, fg_color="transparent")
        payload_box.grid(row=2, column=0, sticky="ew", padx=18, pady=6)
        payload_box.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(payload_box, text="Payload", width=110, anchor="w", text_color=TEXT_MUTED).grid(
            row=0, column=0, sticky="nw", padx=(0, 8)
        )
        self.payload_list = ctk.CTkTextbox(
            payload_box, height=90, fg_color=BG_INPUT, text_color=TEXT, wrap="none"
        )
        self.payload_list.grid(row=0, column=1, sticky="ew")
        self.payload_list.insert("end", "No files selected.")
        self.payload_list.configure(state="disabled")
        btns = ctk.CTkFrame(payload_box, fg_color="transparent")
        btns.grid(row=0, column=2, sticky="n", padx=(8, 0))
        ctk.CTkButton(
            btns, text="Add", width=90, height=32, fg_color=CYAN_DIM, hover_color=CYAN, command=self._add_payload
        ).pack(pady=(0, 6))
        ctk.CTkButton(
            btns, text="Clear", width=90, height=32, fg_color=CYAN_DIM, hover_color=CYAN, command=self._clear_payload
        ).pack()

        self.pack_output = PathRow(card, "Output", self._browse_pack_output, "output.png")
        self.pack_output.grid(row=3, column=0, sticky="ew", padx=18, pady=6)

        self.pack_crypto = EncryptionPanel(card)
        self.pack_crypto.grid(row=4, column=0, sticky="ew", padx=18, pady=(10, 8))

        ctk.CTkButton(
            card,
            text="Pack files",
            height=44,
            font=ctk.CTkFont(size=15, weight="bold"),
            command=self._do_pack,
        ).grid(row=5, column=0, sticky="ew", padx=18, pady=(8, 18))
        return frame

    def _make_extract_view(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid_columnconfigure(0, weight=1)

        card = ctk.CTkFrame(frame, fg_color=BG_PANEL, corner_radius=14)
        card.grid(row=0, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            card,
            text="Pull hidden ZIP members out of a polyglot cover file.",
            text_color=TEXT_MUTED,
            wraplength=700,
            justify="left",
        ).grid(row=0, column=0, sticky="w", padx=18, pady=(16, 12))

        self.extract_input = PathRow(card, "Polyglot", self._browse_extract_input, "polyglot.png")
        self.extract_input.grid(row=1, column=0, sticky="ew", padx=18, pady=6)
        self.extract_output = PathRow(card, "Output dir", self._browse_extract_dir, "optional — defaults beside input")
        self.extract_output.grid(row=2, column=0, sticky="ew", padx=18, pady=6)

        self.extract_crypto = EncryptionPanel(card)
        self.extract_crypto.grid(row=3, column=0, sticky="ew", padx=18, pady=(10, 8))

        ctk.CTkButton(
            card,
            text="Extract files",
            height=44,
            font=ctk.CTkFont(size=15, weight="bold"),
            command=self._do_extract,
        ).grid(row=4, column=0, sticky="ew", padx=18, pady=(8, 18))
        return frame

    def _make_detect_view(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid_columnconfigure(0, weight=1)

        card = ctk.CTkFrame(frame, fg_color=BG_PANEL, corner_radius=14)
        card.grid(row=0, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            card,
            text="Scan a single file — or an entire folder — for embedded ZIP signatures.",
            text_color=TEXT_MUTED,
            wraplength=700,
            justify="left",
        ).grid(row=0, column=0, sticky="w", padx=18, pady=(16, 12))

        self.detect_target = PathRow(
            card, "Target", self._browse_detect_target, "file to analyze (leave empty to scan a folder)"
        )
        self.detect_target.grid(row=1, column=0, sticky="ew", padx=18, pady=6)
        self.detect_folder = PathRow(
            card, "Folder scan", self._browse_detect_folder, "scan all supported files in this folder"
        )
        self.detect_folder.grid(row=2, column=0, sticky="ew", padx=18, pady=6)

        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.grid(row=3, column=0, sticky="ew", padx=18, pady=(12, 18))
        actions.grid_columnconfigure((0, 1), weight=1)
        ctk.CTkButton(
            actions,
            text="Detect file",
            height=44,
            font=ctk.CTkFont(size=15, weight="bold"),
            command=self._do_detect_file,
        ).grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ctk.CTkButton(
            actions,
            text="Scan folder",
            height=44,
            font=ctk.CTkFont(size=15, weight="bold"),
            fg_color=CYAN_DIM,
            hover_color=CYAN,
            command=self._do_detect_folder,
        ).grid(row=0, column=1, sticky="ew", padx=(8, 0))
        return frame

    def _make_chat_view(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid_columnconfigure(0, weight=1)

        card = ctk.CTkFrame(frame, fg_color=BG_PANEL, corner_radius=14)
        card.grid(row=0, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            card,
            text="Hidden chat logs stored inside any supported cover format.",
            text_color=TEXT_MUTED,
            wraplength=700,
            justify="left",
        ).grid(row=0, column=0, sticky="w", padx=16, pady=(12, 6))

        self.chat_action = ctk.CTkSegmentedButton(
            card,
            values=["Create", "Add", "Read", "Export"],
            height=32,
        )
        self.chat_action.set("Create")
        self.chat_action.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 8))

        self.chat_cover = PathRow(card, "Cover", self._browse_chat_cover, "cover image / file")
        self.chat_cover.grid(row=2, column=0, sticky="ew", padx=16, pady=3)
        self.chat_file = PathRow(card, "Chat file", self._browse_chat_file, "existing hidden chat")
        self.chat_file.grid(row=3, column=0, sticky="ew", padx=16, pady=3)
        self.chat_output = PathRow(card, "Output", self._browse_chat_output, "output path")
        self.chat_output.grid(row=4, column=0, sticky="ew", padx=16, pady=3)

        meta = ctk.CTkFrame(card, fg_color="transparent")
        meta.grid(row=5, column=0, sticky="ew", padx=16, pady=3)
        meta.grid_columnconfigure(1, weight=1)
        meta.grid_columnconfigure(3, weight=1)

        ctk.CTkLabel(meta, text="Title", width=70, anchor="w", text_color=TEXT_MUTED).grid(
            row=0, column=0, sticky="w", padx=(0, 6)
        )
        self.chat_title = ctk.CTkEntry(meta, placeholder_text="Chat Log", height=32, fg_color=BG_INPUT)
        self.chat_title.grid(row=0, column=1, sticky="ew", padx=(0, 12))
        ctk.CTkLabel(meta, text="Sender", width=70, anchor="w", text_color=TEXT_MUTED).grid(
            row=0, column=2, sticky="w", padx=(0, 6)
        )
        self.chat_sender = ctk.CTkEntry(meta, placeholder_text="Alice", height=32, fg_color=BG_INPUT)
        self.chat_sender.grid(row=0, column=3, sticky="ew")

        ctk.CTkLabel(meta, text="Message", width=70, anchor="w", text_color=TEXT_MUTED).grid(
            row=1, column=0, sticky="nw", padx=(0, 6), pady=(6, 0)
        )
        self.chat_message = ctk.CTkTextbox(meta, height=48, fg_color=BG_INPUT, text_color=TEXT)
        self.chat_message.grid(row=1, column=1, columnspan=3, sticky="ew", pady=(6, 0))

        fmt = ctk.CTkFrame(card, fg_color="transparent")
        fmt.grid(row=6, column=0, sticky="ew", padx=16, pady=4)
        ctk.CTkLabel(fmt, text="Read format", width=110, anchor="w", text_color=TEXT_MUTED).pack(
            side="left", padx=(0, 8)
        )
        self.chat_format = ctk.CTkOptionMenu(
            fmt, values=["terminal", "json", "html"], width=140, height=30
        )
        self.chat_format.set("terminal")
        self.chat_format.pack(side="left")

        self.chat_crypto = EncryptionPanel(card)
        self.chat_crypto.grid(row=7, column=0, sticky="ew", padx=16, pady=(6, 4))

        ctk.CTkButton(
            card,
            text="Run chat action",
            height=40,
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self._do_chat,
        ).grid(row=8, column=0, sticky="ew", padx=16, pady=(4, 14))
        return frame

    # ── navigation ──────────────────────────────────────────────────────
    def _show(self, name: str) -> None:
        self.header.configure(text=name)
        for key, view in self._views.items():
            if key == name:
                view.grid(row=0, column=0, sticky="nsew")
            else:
                view.grid_forget()
        for key, btn in self._nav_buttons.items():
            if key == name:
                btn.configure(fg_color=CYAN, hover_color=CYAN_BRIGHT, text_color="#F0FDFF")
            else:
                btn.configure(fg_color="transparent", hover_color=CYAN_DIM, text_color=TEXT)

    # ── file pickers ────────────────────────────────────────────────────
    def _browse_pack_cover(self) -> None:
        path = filedialog.askopenfilename(title="Select cover file")
        if path:
            self.pack_cover.set(path)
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
            self.payload_list.insert("end", "No files selected.")
        else:
            self.payload_list.insert("end", "\n".join(self._payload_files))
        self.payload_list.configure(state="disabled")

    def _browse_extract_input(self) -> None:
        path = filedialog.askopenfilename(title="Select polyglot file")
        if path:
            self.extract_input.set(path)

    def _browse_extract_dir(self) -> None:
        path = filedialog.askdirectory(title="Select output directory")
        if path:
            self.extract_output.set(path)

    def _browse_detect_target(self) -> None:
        path = filedialog.askopenfilename(title="Select file to analyze")
        if path:
            self.detect_target.set(path)

    def _browse_detect_folder(self) -> None:
        path = filedialog.askdirectory(title="Select folder to scan")
        if path:
            self.detect_folder.set(path)

    def _browse_chat_cover(self) -> None:
        path = filedialog.askopenfilename(title="Select cover file")
        if path:
            self.chat_cover.set(path)

    def _browse_chat_file(self) -> None:
        path = filedialog.askopenfilename(title="Select chat polyglot")
        if path:
            self.chat_file.set(path)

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
        self._start(args)

    def _do_detect_file(self) -> None:
        target = self.detect_target.get()
        if not target:
            messagebox.showwarning("Detect", "Select a file to analyze.")
            return
        self._start(["detect", target], cwd=os.path.dirname(target) or SCRIPT_DIR)

    def _do_detect_folder(self) -> None:
        folder = self.detect_folder.get()
        if not folder:
            messagebox.showwarning("Detect", "Select a folder to scan.")
            return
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
        elif action == "read":
            chat = self.chat_file.get()
            if not chat:
                messagebox.showwarning("Chat", "Select a chat file to read.")
                return
            args = ["chat", "read", chat, f"--format={self.chat_format.get()}", *crypto]
        else:  # export
            chat = self.chat_file.get()
            out = self.chat_output.get()
            if not chat or not out:
                messagebox.showwarning("Chat", "Chat file and output are required for Export.")
                return
            args = ["chat", "export", chat, out, *crypto]

        self._start(args)

    def _start(self, args: list[str], cwd: Optional[str] = None) -> None:
        if self._busy:
            messagebox.showinfo("PolyZip", "A command is already running.")
            return
        if not os.path.isfile(POLY_SCRIPT):
            messagebox.showerror("PolyZip", f"Missing poly.py at:\n{POLY_SCRIPT}")
            return
        self._busy = True
        self.status.configure(text="Running…", text_color=CYAN_BRIGHT)
        self._append_log(f"$ poly.py {' '.join(self._redact(args))}")
        self._runner.run(args, cwd=cwd)

    @staticmethod
    def _redact(args: list[str]) -> list[str]:
        out = []
        for a in args:
            if a.startswith("--password="):
                out.append("--password=***")
            else:
                out.append(a)
        return out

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
                        self.status.configure(text="Done", text_color=SUCCESS)
                        self._append_log("[✓] Finished successfully")
                    else:
                        self.status.configure(text=f"Exit {code}", text_color=DANGER)
                        self._append_log(f"[!] Process exited with code {code}")
        except queue.Empty:
            pass
        self.after(80, self._drain_queue)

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
    # Prefer a crisp default font where available; fall back silently.
    try:
        if platform.system() == "Darwin":
            app.option_add("*Font", "SF Pro Text 12")
        elif platform.system() == "Windows":
            app.option_add("*Font", "Segoe UI 11")
        else:
            app.option_add("*Font", "Ubuntu 11")
    except tk.TclError:
        pass
    app.mainloop()


if __name__ == "__main__":
    main()
