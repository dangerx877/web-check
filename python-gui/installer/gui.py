"""tkinter/ttk wizard: Welcome -> Location -> Components -> Progress -> Finish, plus the Repair and Uninstall
pages. Long work runs in a worker thread; its events reach the UI through a queue polled with ``after()``."""

from __future__ import annotations

import argparse
import os
import queue
import subprocess  # nosec B404 - launches the installed app with a fixed argv
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Any, Callable

import tkinter as tk
from tkinter import filedialog, font as tkfont, messagebox, ttk

from . import (COMPONENTS, DEFAULT_COMPONENTS, DOCS_URL, INSTALLER_VERSION, LICENSE_NAME, LICENSE_SUMMARY, PRODUCT,
               RESPONSIBLE_USE)
from . import manifest as M
from . import platforms as P
from .install import InstallOptions, Installer, password_problems, password_strength
from .layout import Layout, Source, detect_source
from .procs import creation_flags

HEADER_BG = "#14304d"
CRUMB_BG = "#0e2238"
HEADER_FG = "#ffffff"
HEADER_DIM = "#8fa9c7"
HEADER_DONE = "#c5d6ea"
ACCENT = "#2563c9"
OK_FG, FAIL_FG, WARN_FG, MUTED_FG = "#1b7f3b", "#c0392b", "#b26a00", "#6b7280"
ICONS = {"pending": "○", "running": "▶", "ok": "✓", "failed": "✗", "warning": "!", "skipped": "–",
         "cancelled": "✗", "problem": "✗"}
ICON_FG = {"ok": OK_FG, "failed": FAIL_FG, "problem": FAIL_FG, "cancelled": FAIL_FG, "warning": WARN_FG,
           "running": ACCENT, "pending": MUTED_FG, "skipped": MUTED_FG}

FLOWS = {
    "install": ["welcome", "location", "components", "progress", "finish"],
    "modify": ["welcome", "components", "progress", "finish"],
    "repair": ["repair"],
    "uninstall": ["uninstall"],
}
STEP_NAMES = {"welcome": "Welcome", "location": "Location", "components": "Components", "progress": "Install",
              "finish": "Finish", "repair": "Repair", "uninstall": "Uninstall"}


# ===================================================================== base --
class Page(ttk.Frame):
    title = ""
    subtitle = ""
    next_label = "Next ›"

    def __init__(self, app: "App"):
        super().__init__(app.body, padding=(24, 18, 24, 10), style="Body.TFrame")
        self.app = app
        self.error_var = tk.StringVar(value="")

    def on_show(self) -> None:
        pass

    def validate(self) -> list[str]:
        return []

    def error_label(self, parent: tk.Misc) -> ttk.Label:
        return ttk.Label(parent, textvariable=self.error_var, style="Error.TLabel", wraplength=640, justify="left")

    def heading(self, text: str) -> ttk.Label:
        return ttk.Label(self, text=text, style="H2.TLabel")


def scrolled_text(parent: tk.Misc, height: int = 8, mono: bool = True) -> tuple[ttk.Frame, tk.Text]:
    fr = ttk.Frame(parent, style="Body.TFrame")
    txt = tk.Text(fr, height=height, wrap="word" if not mono else "none", relief="flat", borderwidth=0,
                  highlightthickness=1, highlightbackground="#cfd6df", background="#fbfcfd", padx=8, pady=6,
                  font=("TkFixedFont" if mono else "TkTextFont"))
    sb = ttk.Scrollbar(fr, orient="vertical", command=txt.yview)
    txt.configure(yscrollcommand=sb.set)
    txt.grid(row=0, column=0, sticky="nsew")
    sb.grid(row=0, column=1, sticky="ns")
    fr.rowconfigure(0, weight=1)
    fr.columnconfigure(0, weight=1)
    txt.tag_configure("ok", foreground=OK_FG)
    txt.tag_configure("fail", foreground=FAIL_FG)
    txt.tag_configure("warn", foreground=WARN_FG)
    txt.tag_configure("muted", foreground=MUTED_FG)
    txt.tag_configure("bold", font=("TkDefaultFont", 10, "bold"))
    return fr, txt


def set_text(txt: tk.Text, text: str) -> None:
    txt.configure(state="normal")
    txt.delete("1.0", "end")
    txt.insert("end", text)
    txt.configure(state="disabled")


# ================================================================== welcome --
class WelcomePage(Page):
    title = "Welcome"

    def __init__(self, app: "App"):
        super().__init__(app)
        src = app.source
        ver = src.version if src else "?"
        self.subtitle = f"This wizard installs {PRODUCT} {ver} for your user account (no administrator rights)."
        ttk.Label(self, text=f"Welcome to {PRODUCT} {ver}", style="H1.TLabel").pack(anchor="w")
        ttk.Label(self, text="Research, website analysis and defensive security platform – desktop app, CLI, "
                  "REST API and background workers.", style="Body.TLabel", wraplength=660,
                  justify="left").pack(anchor="w", pady=(4, 12))
        box = ttk.LabelFrame(self, text=f" Licence ({LICENSE_NAME}) ", padding=(12, 6), style="Card.TLabelframe")
        box.pack(fill="x")
        ttk.Label(box, text=LICENSE_SUMMARY, wraplength=630, justify="left", style="Card.TLabel").pack(anchor="w")
        box = ttk.LabelFrame(self, text=" Responsible use ", padding=(12, 6), style="Card.TLabelframe")
        box.pack(fill="x", pady=(10, 0))
        ttk.Label(box, text=RESPONSIBLE_USE, wraplength=630, justify="left", style="Card.TLabel").pack(anchor="w")
        self.accept_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self, text="I accept the licence and will use WebCheck Pro responsibly",
                        variable=self.accept_var, style="Body.TCheckbutton").pack(anchor="w", pady=(12, 0))
        self.maint = ttk.LabelFrame(self, text=" Existing installation ", padding=(12, 6), style="Card.TLabelframe")
        self.maint_var = tk.StringVar(value="modify")
        self.maint_label = ttk.Label(self.maint, text="", style="Card.TLabel", wraplength=630)
        self.maint_label.pack(anchor="w", pady=(0, 4))
        row = ttk.Frame(self.maint, style="Card.TFrame")
        row.pack(anchor="w")
        for val, text in (("modify", "Modify (change components / upgrade)"), ("repair", "Repair"),
                          ("uninstall", "Uninstall")):
            ttk.Radiobutton(row, text=text, value=val, variable=self.maint_var,
                            style="Card.TRadiobutton").pack(side="left", padx=(0, 18))
        if app.existing:
            self.maint_label.configure(text=f"{PRODUCT} {app.existing_manifest.get('version', '?')} is installed in "
                                            f"{app.existing}. Choose what to do:")
            self.maint.pack(fill="x", pady=(12, 0))
        self.error_label(self).pack(anchor="w", pady=(8, 0))

    def validate(self) -> list[str]:
        if self.app.existing and self.maint_var.get() in ("repair", "uninstall"):
            return []
        if self.app.source is None:
            return [self.app.source_error or "no WebCheck Pro package next to the installer"]
        if not self.accept_var.get():
            return ["Please accept the licence and the responsible-use notice to continue."]
        return []


# ================================================================= location --
class LocationPage(Page):
    title = "Install location"
    subtitle = "Choose the folder for the program files. Your data (database, backups) is stored separately."

    def __init__(self, app: "App"):
        super().__init__(app)
        self.heading("Install folder").pack(anchor="w")
        row = ttk.Frame(self, style="Body.TFrame")
        row.pack(fill="x", pady=(6, 0))
        self.path_var = tk.StringVar(value=str(app.args.location or P.default_location()))
        self.entry = ttk.Entry(row, textvariable=self.path_var, font=("TkDefaultFont", 10))
        self.entry.pack(side="left", fill="x", expand=True, ipady=3)
        ttk.Button(row, text="Browse…", command=self.browse).pack(side="left", padx=(8, 0))
        info = ttk.Frame(self, style="Body.TFrame")
        info.pack(fill="x", pady=(14, 0))
        self.vars = {k: tk.StringVar(value="…") for k in ("free", "need", "write", "data")}
        for i, (k, label) in enumerate((("need", "Space required"), ("free", "Space available"),
                                        ("write", "Writable"), ("data", "User data folder"))):
            ttk.Label(info, text=label + ":", style="Muted.TLabel").grid(row=i, column=0, sticky="w", pady=2)
            ttk.Label(info, textvariable=self.vars[k], style="Body.TLabel").grid(row=i, column=1, sticky="w",
                                                                                 padx=(12, 0), pady=2)
        ttk.Label(self, text="Per-user install: no administrator rights are needed. Uninstalling removes this "
                  "folder; your data stays unless you choose to delete it.", style="Muted.TLabel", wraplength=660,
                  justify="left").pack(anchor="w", pady=(16, 0))
        self.warn_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.warn_var, style="Warn.TLabel", wraplength=660).pack(anchor="w", pady=(8, 0))
        self.error_label(self).pack(anchor="w", pady=(4, 0))
        self.path_var.trace_add("write", lambda *_: self.app.root.after_idle(self.refresh))
        self.vars["data"].set(str(P.app_data_dirs()["data_dir"]))

    def browse(self) -> None:
        d = filedialog.askdirectory(parent=self, initialdir=str(P.nearest_existing(Path(self.path_var.get() or "~").expanduser())),
                                    title="Choose the install folder", mustexist=False)
        if d:
            p = Path(d)
            if p.is_dir() and any(p.iterdir()) and not (p / M.manifest_path("").name).exists():
                p = p / "WebCheckPro"
            self.path_var.set(str(p))

    def check(self) -> P.LocationCheck:
        src = self.app.source
        return P.check_install_location(self.path_var.get(), components=self.app.components(),
                                        source_dir=src.root if src else None)

    def refresh(self) -> None:
        chk = self.check()
        self.vars["need"].set(f"about {P.required_space_mb(self.app.components())} MB")
        self.vars["free"].set(f"{chk.free_mb} MB" if chk.free_mb is not None else "–")
        try:
            w = P.is_writable_dir(Path(str(chk.path)))
        except OSError:
            w = False
        self.vars["write"].set("yes" if w else "no")
        notes = list(chk.warnings)
        if chk.existing_install:
            notes.append("An existing installation in this folder will be upgraded.")
        self.warn_var.set("  ".join(notes))
        self.error_var.set("\n".join(chk.errors) if chk.errors and self.path_var.get().strip() else "")

    def on_show(self) -> None:
        self.refresh()
        self.entry.focus_set()

    def validate(self) -> list[str]:
        return self.check().errors


# =============================================================== components --
class ComponentsPage(Page):
    title = "Components"
    subtitle = "Select what to install and how to set it up."
    next_label = "Install"

    def __init__(self, app: "App"):
        super().__init__(app)
        modify = app.flow_name == "modify"
        prev = app.existing_manifest.get("components") if modify else None
        cols = ttk.Frame(self, style="Body.TFrame")
        cols.pack(fill="both", expand=True)
        left = ttk.LabelFrame(cols, text=" Components ", padding=(12, 8), style="Card.TLabelframe")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        right = ttk.LabelFrame(cols, text=" Options ", padding=(12, 8), style="Card.TLabelframe")
        right.grid(row=0, column=1, sticky="nsew")
        cols.columnconfigure(0, weight=1, uniform="c")
        cols.columnconfigure(1, weight=1, uniform="c")
        self.comp_vars: dict[str, tk.BooleanVar] = {}
        for key, (title, desc) in COMPONENTS.items():
            v = tk.BooleanVar(value=key in (prev if prev is not None else DEFAULT_COMPONENTS))
            self.comp_vars[key] = v
            ttk.Checkbutton(left, text=title, variable=v, style="Card.TCheckbutton",
                            command=self.update_size).pack(anchor="w", pady=(4, 0))
            ttk.Label(left, text=desc, style="CardMuted.TLabel", wraplength=280, justify="left").pack(anchor="w",
                                                                                                    padx=(24, 0))
        self.size_var = tk.StringVar()
        ttk.Label(left, textvariable=self.size_var, style="Card.TLabel").pack(anchor="w", pady=(10, 0))
        opts = app.existing_manifest.get("options", {}) if modify else {}
        self.desktop_var = tk.BooleanVar(value=opts.get("desktop_shortcut", True))
        self.menu_var = tk.BooleanVar(value=opts.get("menu_entry", True))
        self.init_var = tk.BooleanVar(value=not modify)
        menu_name = {"win32": "Start Menu entries", "darwin": "Applications entry"}.get(sys.platform, "Application menu entries")
        ttk.Checkbutton(right, text="Desktop shortcut", variable=self.desktop_var, style="Card.TCheckbutton").pack(anchor="w", pady=2)
        ttk.Checkbutton(right, text=menu_name, variable=self.menu_var, style="Card.TCheckbutton").pack(anchor="w", pady=2)
        ttk.Checkbutton(right, text="Initialise after install (config, database, admin)", variable=self.init_var,
                        style="Card.TCheckbutton", command=self.toggle_init).pack(anchor="w", pady=(2, 6))
        self.admin = ttk.Frame(right, style="Card.TFrame")
        self.admin.pack(fill="x", padx=(24, 0))
        self.user_var = tk.StringVar(value="admin")
        self.pw_var = tk.StringVar()
        self.pw2_var = tk.StringVar()
        self.entries = []
        for i, (label, var, show) in enumerate((("Admin username", self.user_var, ""), ("Password", self.pw_var, "•"),
                                                ("Confirm password", self.pw2_var, "•"))):
            ttk.Label(self.admin, text=label, style="Card.TLabel").grid(row=i, column=0, sticky="w", pady=3)
            e = ttk.Entry(self.admin, textvariable=var, show=show, width=22)
            e.grid(row=i, column=1, sticky="ew", padx=(8, 0), pady=3)
            self.entries.append(e)
        self.admin.columnconfigure(1, weight=1)
        self.meter = ttk.Progressbar(self.admin, maximum=4, length=120, style="Weak.Horizontal.TProgressbar")
        self.meter.grid(row=3, column=1, sticky="ew", padx=(8, 0), pady=(4, 0))
        self.meter_var = tk.StringVar()
        ttk.Label(self.admin, textvariable=self.meter_var, style="CardMuted.TLabel").grid(row=3, column=0, sticky="w")
        ttk.Label(right, text="The password is passed to 'webcheck-pro init' through standard input – never on "
                  "the command line and never written to a log.", style="CardMuted.TLabel", wraplength=280,
                  justify="left").pack(anchor="w", pady=(8, 0))
        for v in (self.pw_var, self.user_var):
            v.trace_add("write", lambda *_: self.update_meter())
        self.error_label(self).pack(anchor="w", pady=(8, 0))
        self.update_size()
        self.toggle_init()

    def components(self) -> list[str]:
        return [k for k, v in self.comp_vars.items() if v.get()]

    def update_size(self) -> None:
        self.size_var.set(f"Disk space needed: about {P.required_space_mb(self.components())} MB")

    def update_meter(self) -> None:
        score, label = password_strength(self.pw_var.get(), self.user_var.get())
        self.meter.configure(value=score, style=("Weak" if score <= 1 else "Fair" if score == 2 else "Strong")
                             + ".Horizontal.TProgressbar")
        self.meter_var.set(f"Strength: {label}" if label else "Strength")

    def toggle_init(self) -> None:
        state = "normal" if self.init_var.get() else "disabled"
        for e in self.entries:
            e.configure(state=state)

    def validate(self) -> list[str]:
        errs = []
        comps = self.components()
        if not ({"desktop", "server"} & set(comps)):
            errs.append("Select at least the Desktop app or the Server components.")
        if self.init_var.get():
            user = self.user_var.get().strip()
            if not user:
                errs.append("Enter an admin username (or untick 'Initialise after install').")
            pw = self.pw_var.get()
            if pw != self.pw2_var.get():
                errs.append("The passwords do not match.")
            errs += [f"Password {p}." for p in password_problems(pw, user)]
        return errs


# ================================================================= progress --
class ProgressPage(Page):
    title = "Installing"
    subtitle = "Every step runs for real; pip's output is shown live below."
    next_label = "Next ›"

    def __init__(self, app: "App"):
        super().__init__(app)
        top = ttk.Frame(self, style="Body.TFrame")
        top.pack(fill="x")
        self.steps_frame = ttk.Frame(top, style="Body.TFrame")
        self.steps_frame.pack(fill="x")
        self.rows: list[tuple[tk.Label, ttk.Label]] = []
        self.bar = ttk.Progressbar(self, maximum=1.0, mode="determinate", style="Accent.Horizontal.TProgressbar")
        self.bar.pack(fill="x", pady=(10, 4))
        self.status_var = tk.StringVar(value="Preparing…")
        ttk.Label(self, textvariable=self.status_var, style="Muted.TLabel").pack(anchor="w")
        fr, self.log = scrolled_text(self, height=9)
        fr.pack(fill="both", expand=True, pady=(6, 0))
        self.log.configure(state="disabled")
        self.result: dict[str, Any] | None = None
        self.started = False
        self.cancel = threading.Event()

    def set_steps(self, titles: list[str]) -> None:
        for w in self.steps_frame.winfo_children():
            w.destroy()
        self.rows = []
        half = (len(titles) + 1) // 2
        for i, t in enumerate(titles):
            col = 0 if i < half else 2
            r = i if i < half else i - half
            icon = tk.Label(self.steps_frame, text=ICONS["pending"], fg=ICON_FG["pending"], bg=self.app.bg,
                            font=("TkDefaultFont", 11, "bold"), width=2)
            icon.grid(row=r, column=col, sticky="w")
            lab = ttk.Label(self.steps_frame, text=t, style="Body.TLabel")
            lab.grid(row=r, column=col + 1, sticky="w", padx=(2, 16))
            self.rows.append((icon, lab))
        self.steps_frame.columnconfigure(1, weight=1)
        self.steps_frame.columnconfigure(3, weight=1)

    def append(self, line: str) -> None:
        self.log.configure(state="normal")
        tag = "fail" if ("error" in line.lower() or "failed" in line.lower()) else (
            "bold" if line.startswith("==>") else ("muted" if line.startswith("$ ") else ""))
        self.log.insert("end", line + "\n", tag)
        if int(self.log.index("end-1c").split(".")[0]) > 6000:
            self.log.delete("1.0", "1000.0")
        self.log.see("end")
        self.log.configure(state="disabled")

    def on_show(self) -> None:
        if self.started:
            return
        self.started = True
        app = self.app
        app.btn_next.configure(state="disabled")
        app.btn_back.configure(state="disabled")
        opts = app.install_options()
        self.installer = Installer(opts, emit=app.events.put, cancel=self.cancel)
        self.set_steps([s.title for s in self.installer.steps])
        app.start_worker(self.installer.run)

    def handle(self, ev: dict[str, Any]) -> None:
        t = ev["type"]
        if t == "log":
            self.append(ev["line"])
        elif t == "step":
            i, st = ev["index"], ev["status"]
            if i < len(self.rows):
                icon, lab = self.rows[i]
                icon.configure(text=ICONS.get(st, "?"), fg=ICON_FG.get(st, MUTED_FG))
                lab.configure(style="Bold.TLabel" if st == "running" else "Body.TLabel")
                if st == "running":
                    self.status_var.set(lab.cget("text") + "…")
        elif t == "progress":
            self.bar.configure(value=ev["value"])
        elif t == "done":
            self.result = ev["result"]
            r = self.result
            self.status_var.set("Installation complete." if r["ok"] else
                                "Cancelled – partial installation removed." if r["cancelled"] else f"Failed: {r['error']}")
            self.app.btn_next.configure(state="normal")
            self.app.btn_cancel.configure(state="disabled")
            self.app.busy = False

    def request_cancel(self) -> bool:
        if not self.app.busy:
            return True
        if self.app.ask("Cancel installation", "Stop the installation? Files created so far are removed."):
            self.cancel.set()
            self.status_var.set("Cancelling – stopping the running command…")
            self.app.btn_cancel.configure(state="disabled")
        return False


# =================================================================== finish --
class FinishPage(Page):
    title = "Finished"
    next_label = "Close"

    def __init__(self, app: "App"):
        super().__init__(app)
        self.head = ttk.Label(self, text="", style="H1.TLabel")
        self.head.pack(anchor="w")
        self.msg = ttk.Label(self, text="", style="Body.TLabel", wraplength=660, justify="left")
        self.msg.pack(anchor="w", pady=(6, 12))
        self.launch_var = tk.BooleanVar(value=True)
        self.docs_var = tk.BooleanVar(value=False)
        self.cb_launch = ttk.Checkbutton(self, text=f"Launch {PRODUCT} now", variable=self.launch_var,
                                         style="Body.TCheckbutton")
        self.cb_docs = ttk.Checkbutton(self, text="Open the documentation", variable=self.docs_var,
                                       style="Body.TCheckbutton")
        self.cb_launch.pack(anchor="w", pady=2)
        self.cb_docs.pack(anchor="w", pady=2)
        fr, self.summary = scrolled_text(self, height=8, mono=False)
        fr.pack(fill="both", expand=True, pady=(12, 0))

    def on_show(self) -> None:
        r = self.app.pages["progress"].result or {}
        ok = bool(r.get("ok"))
        self.subtitle = "Setup has finished." if ok else "Setup did not complete."
        self.app.set_header(self)
        self.head.configure(text=f"{PRODUCT} is ready" if ok else
                            ("Installation cancelled" if r.get("cancelled") else "Installation failed"))
        loc = self.app.install_options().location
        self.msg.configure(text=(f"Installed in {loc}. Use the Start Menu / application menu entries to start, "
                                 f"repair or uninstall it." if ok else
                                 f"{r.get('error') or 'Cancelled by the user.'}\nSee the log for details."))
        self.summary.configure(state="normal")
        self.summary.delete("1.0", "end")
        for s in r.get("steps", []):
            tag = {"ok": "ok", "failed": "fail", "warning": "warn"}.get(s["status"], "muted")
            self.summary.insert("end", f"{ICONS.get(s['status'], '?')}  {s['title']}", tag)
            self.summary.insert("end", (f" – {s['detail']}" if s.get("detail") else "") + "\n", "muted")
        if r.get("log"):
            self.summary.insert("end", f"\nLog: {r['log']}\n", "muted")
        self.summary.configure(state="disabled")
        desktop = "desktop" in self.app.components()
        if not (ok and desktop):
            self.launch_var.set(False)
            self.cb_launch.configure(state="disabled")
        self.app.btn_back.configure(state="disabled")
        self.app.btn_cancel.configure(state="disabled")

    def finish(self) -> None:
        if self.launch_var.get():
            gui = Layout(self.app.install_options().location).gui
            if gui.exists():
                subprocess.Popen([str(gui)], cwd=str(Path.home()), close_fds=True,  # nosec B603
                                 creationflags=creation_flags(), start_new_session=os.name != "nt")
        if self.docs_var.get():
            webbrowser.open(DOCS_URL)


# =================================================================== repair --
class RepairPage(Page):
    title = "Repair"
    subtitle = "Check the installation and fix what is broken. Your data is never deleted."
    next_label = "Close"

    def __init__(self, app: "App"):
        super().__init__(app)
        row = ttk.Frame(self, style="Body.TFrame")
        row.pack(fill="x")
        ttk.Label(row, text="Installation:", style="Body.TLabel").pack(side="left")
        self.loc_var = tk.StringVar(value=str(app.existing or app.args.location or ""))
        ttk.Entry(row, textvariable=self.loc_var).pack(side="left", fill="x", expand=True, padx=8, ipady=2)
        ttk.Button(row, text="Browse…", command=self.browse).pack(side="left")
        self.btn_check = ttk.Button(row, text="Check", command=self.run_check)
        self.btn_check.pack(side="left", padx=(8, 0))
        self.btn_repair = ttk.Button(row, text="Repair", style="Accent.TButton", command=self.run_repair,
                                     state="disabled")
        self.btn_repair.pack(side="left", padx=(8, 0))
        cols = ("status", "check", "detail", "fix")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=7, style="Report.Treeview")
        for c, w, title in (("status", 92, "Status"), ("check", 190, "Check"), ("detail", 300, "Details"),
                            ("fix", 180, "Repair action")):
            self.tree.heading(c, text=title, anchor="w")
            self.tree.column(c, width=w, anchor="w", stretch=c in ("detail", "fix"))
        for st, fg in ICON_FG.items():
            self.tree.tag_configure(st, foreground=fg)
        self.tree.pack(fill="both", expand=True, pady=(10, 6))
        self.status_var = tk.StringVar(value="Press Check to examine the installation.")
        ttk.Label(self, textvariable=self.status_var, style="Muted.TLabel", wraplength=700).pack(anchor="w")
        fr, self.log = scrolled_text(self, height=5)
        fr.pack(fill="both", expand=True, pady=(6, 0))
        self.log.configure(state="disabled")
        self.error_label(self).pack(anchor="w")
        self.cancel = threading.Event()
        self.checks: list[Any] = []
        self.report: dict[str, Any] | None = None
        self.repairer = None

    def browse(self) -> None:
        d = filedialog.askdirectory(parent=self, title="Choose the WebCheck Pro install folder", mustexist=True)
        if d:
            self.loc_var.set(d)

    def on_show(self) -> None:
        self.app.btn_back.configure(state="disabled")
        if self.loc_var.get() and not self.checks:
            self.run_check()

    def make_repairer(self):
        from .repair import Repairer
        self.error_var.set("")
        try:
            return Repairer(self.loc_var.get().strip(), emit=self.app.events.put, cancel=self.cancel)
        except M.ManifestError as e:
            self.error_var.set(str(e))
            return None

    def run_check(self) -> None:
        rep = self.make_repairer()
        if rep is None:
            return
        self.repairer = rep
        self.status_var.set("Checking…")
        self.btn_check.configure(state="disabled")
        self.btn_repair.configure(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.app.start_worker(lambda: self.app.events.put({"type": "checks", "checks": rep.run_checks()}))

    def run_repair(self) -> None:
        rep = self.make_repairer()
        if rep is None:
            return
        self.repairer = rep
        restore_ok = False
        if any(c.fix == "restore_backup" for c in self.checks if c.status == "problem"):
            restore_ok = self.app.ask("Database is corrupt", "The database failed its integrity check. Restore the "
                                      "latest backup? The corrupt file is kept next to it (*.corrupt-<time>).")
        self.status_var.set("Repairing…")
        self.btn_check.configure(state="disabled")
        self.btn_repair.configure(state="disabled")
        self.app.start_worker(lambda: rep.repair(apply=True, allow_restore=restore_ok))

    def show_checks(self, before: list[Any], after: list[Any] | None = None) -> None:
        self.tree.delete(*self.tree.get_children())
        aft = {c.key: c for c in (after or [])}
        rank = {"problem": 0, "warning": 1}
        for c in sorted(before, key=lambda c: rank.get(c.status, 2)):     # problems first (stable order)
            a = aft.get(c.key)
            final = a or c
            status = f"{ICONS.get(final.status, '?')} {final.status}"
            if a is not None and a.status != c.status:
                status = f"{ICONS.get(c.status, '?')}→{ICONS.get(a.status, '?')} {a.status}"
            fix = c.fix_short if c.status == "problem" else ""
            if a is not None and c.status == "problem":
                fix = ("✓ " if a.status == "ok" else "✗ ") + c.fix_short if c.fix else "no automatic fix"
            iid = self.tree.insert("", "end", values=(status, c.title, final.detail, fix), tags=(final.status,))
            for x in final.items[:12]:
                self.tree.insert(iid, "end", values=("", "", x, ""), tags=(final.status,))
            if final.items:
                self.tree.item(iid, open=final.status != "ok")

    def handle(self, ev: dict[str, Any]) -> None:
        t = ev["type"]
        if t == "log":
            self.log.configure(state="normal")
            self.log.insert("end", ev["line"] + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")
        elif t == "checks":
            self.checks = ev["checks"]
            self.show_checks(self.checks)
            n = sum(c.status == "problem" for c in self.checks)
            fixable = sum(c.status == "problem" and bool(c.fix) for c in self.checks)
            self.status_var.set("No problems found." if not n else f"{n} problem(s) found, {fixable} can be "
                                "repaired automatically. Press Repair.")
            self.btn_check.configure(state="normal")
            self.btn_repair.configure(state="normal" if fixable else "disabled")
            self.app.busy = False
        elif t == "fix":
            if ev["status"] == "running":
                self.status_var.set(ev["title"] + "…")
        elif t == "done":
            from .repair import Check
            r = self.report = ev["result"]
            before = [Check(**c) for c in r["before"]]
            after = [Check(**c) for c in r["after"]]
            self.checks = after or before
            self.show_checks(before, after)
            self.status_var.set(("Repair finished – all checks pass." if r["ok"] else
                                 "Repair finished – some problems remain (see the report).") + f"  Report: {r['log']}")
            self.btn_check.configure(state="normal")
            self.btn_repair.configure(state="normal" if any(c.status == "problem" and c.fix for c in self.checks)
                                      else "disabled")
            self.app.busy = False

    def request_cancel(self) -> bool:
        if self.app.busy:
            self.cancel.set()
            self.status_var.set("Cancelling…")
            return False
        return True


# ================================================================ uninstall --
class UninstallPage(Page):
    title = "Uninstall"
    subtitle = "Remove the program. Your data is kept unless you choose otherwise."
    next_label = "Close"

    def __init__(self, app: "App"):
        super().__init__(app)
        row = ttk.Frame(self, style="Body.TFrame")
        row.pack(fill="x")
        ttk.Label(row, text="Installation:", style="Body.TLabel").pack(side="left")
        self.loc_var = tk.StringVar(value=str(app.existing or app.args.location or ""))
        ttk.Entry(row, textvariable=self.loc_var).pack(side="left", fill="x", expand=True, padx=8, ipady=2)
        ttk.Button(row, text="Browse…", command=self.browse).pack(side="left")
        opts = ttk.LabelFrame(self, text=" User data (config, database, backups, logs) ", padding=(12, 6),
                              style="Card.TLabelframe")
        opts.pack(fill="x", pady=(10, 0))
        self.data_var = tk.StringVar(value="keep")
        ttk.Radiobutton(opts, text="Keep my data (recommended)", value="keep", variable=self.data_var,
                        style="Card.TRadiobutton", command=self.replan).pack(anchor="w")
        ttk.Radiobutton(opts, text="Remove everything, including my data", value="remove", variable=self.data_var,
                        style="Card.TRadiobutton", command=self.replan).pack(anchor="w")
        brow = ttk.Frame(opts, style="Card.TFrame")
        brow.pack(fill="x", pady=(6, 0))
        self.backup_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(brow, text="Back up data first to:", variable=self.backup_var,
                        style="Card.TCheckbutton").pack(side="left")
        self.backup_dir = tk.StringVar(value=str(Path.home() / "WebCheckPro-backup"))
        ttk.Entry(brow, textvariable=self.backup_dir, width=34).pack(side="left", padx=6, fill="x", expand=True)
        ttk.Button(brow, text="…", width=3, command=self.browse_backup).pack(side="left")
        prow = ttk.Frame(opts, style="Card.TFrame")
        prow.pack(fill="x", pady=(4, 0))
        ttk.Label(prow, text="Backup passphrase (optional, includes the master key):",
                  style="CardMuted.TLabel").pack(side="left", padx=(24, 6))
        self.pass_var = tk.StringVar()
        ttk.Entry(prow, textvariable=self.pass_var, show="•", width=20).pack(side="left")
        # bottom rows first (side=bottom) so the plan text never pushes them out of the window
        self.error_label(self).pack(side="bottom", anchor="w")
        bottom = ttk.Frame(self, style="Body.TFrame")
        bottom.pack(side="bottom", fill="x", pady=(6, 0))
        self.status_var = tk.StringVar(value="")
        ttk.Label(bottom, textvariable=self.status_var, style="Muted.TLabel", wraplength=560).pack(side="left")
        self.btn_go = ttk.Button(bottom, text="Uninstall", style="Danger.TButton", command=self.run_uninstall)
        self.btn_go.pack(side="right")
        self.bar = ttk.Progressbar(self, maximum=1.0, style="Accent.Horizontal.TProgressbar")
        self.bar.pack(side="bottom", fill="x", pady=(6, 0))
        fr, self.text = scrolled_text(self, height=6)
        fr.pack(fill="both", expand=True, pady=(10, 0))
        self.plan = None
        self.data_paths: dict[str, str] | None = None
        self.done = False

    def browse(self) -> None:
        d = filedialog.askdirectory(parent=self, title="Choose the WebCheck Pro install folder", mustexist=True)
        if d:
            self.loc_var.set(d)
            self.data_paths = None
            self.on_show()

    def browse_backup(self) -> None:
        d = filedialog.askdirectory(parent=self, title="Back up to", mustexist=False)
        if d:
            self.backup_dir.set(d)

    def on_show(self) -> None:
        self.app.btn_back.configure(state="disabled")
        loc = self.loc_var.get().strip()
        if not loc:
            self.error_var.set("Choose the install folder (Browse…).")
            return
        self.status_var.set("Asking the installed app where its data is…")
        from .install import SessionLog
        from .procs import Runner
        from .uninstall import query_data_paths

        def work() -> None:
            dp = query_data_paths(Layout(Path(loc)), Runner(SessionLog()))
            self.app.events.put({"type": "datapaths", "paths": dp})
        self.app.start_worker(work)

    def replan(self) -> None:
        from .uninstall import plan_uninstall
        self.error_var.set("")
        try:
            self.plan = plan_uninstall(self.loc_var.get().strip(), remove_data=self.data_var.get() == "remove",
                                       data_paths=self.data_paths)
        except M.ManifestError as e:
            self.plan = None
            self.error_var.set(str(e))
            self.btn_go.configure(state="disabled")
            return
        set_text(self.text, self.plan.text())
        self.btn_go.configure(state="normal")

    def run_uninstall(self) -> None:
        if self.plan is None:
            return
        remove = self.data_var.get() == "remove"
        msg = f"Remove {PRODUCT} from {self.plan.location}?"
        if remove:
            msg += "\n\nYour configuration, database, backups and logs will be DELETED" + \
                   (" (after the backup)." if self.backup_var.get() else " – without a backup!")
        if not self.app.ask("Confirm uninstall", msg):
            return
        from .uninstall import Uninstaller
        backup = self.backup_dir.get().strip() if self.backup_var.get() else None
        un = Uninstaller(self.plan, emit=self.app.events.put)
        self.btn_go.configure(state="disabled")
        self.status_var.set("Uninstalling…")
        set_text(self.text, "")
        self.app.btn_cancel.configure(state="disabled")
        pw = self.pass_var.get()
        self.app.start_worker(lambda: un.run(backup_to=backup, passphrase=pw))

    def handle(self, ev: dict[str, Any]) -> None:
        t = ev["type"]
        if t == "datapaths":
            self.data_paths = ev["paths"]
            self.status_var.set("Data folders from the installed app." if self.data_paths else
                                "The app could not be asked; data folders from the install manifest.")
            self.app.busy = False
            self.replan()
        elif t == "log":
            self.text.configure(state="normal")
            self.text.insert("end", ev["line"] + "\n")
            self.text.see("end")
            self.text.configure(state="disabled")
        elif t == "progress":
            self.bar.configure(value=ev["value"])
        elif t == "done":
            from .uninstall import UninstallResult
            r = ev["result"]
            res = UninstallResult(removed=r["removed"], failed=[(x["path"], x["error"]) for x in r["failed"]],
                                  kept=r["kept"], deferred=r["deferred"], backup=r["backup"], notes=r["notes"],
                                  ok=r["ok"], error=r["error"])
            self.text.configure(state="normal")
            self.text.insert("end", "\n" + res.text() + "\n", "bold")
            self.text.see("end")
            self.text.configure(state="disabled")
            self.status_var.set("Done." if r["ok"] and not r["failed"] else "Finished with problems (see below).")
            self.done = True
            self.app.busy = False
            self.app.btn_cancel.configure(state="normal")

    def request_cancel(self) -> bool:
        return not self.app.busy


# ====================================================================== app --
class App:
    def __init__(self, root: tk.Tk, args: argparse.Namespace, *, flow: str | None = None):
        self.root, self.args = root, args
        self.events: queue.Queue = queue.Queue()
        self.busy = False
        self.ask: Callable[[str, str], bool] = lambda title, msg: messagebox.askyesno(title, msg, parent=root)
        try:
            self.source: Source | None = detect_source(args.source)
            self.source_error = ""
        except FileNotFoundError as e:
            self.source, self.source_error = None, str(e)
        from .cli import find_existing
        self.existing = find_existing(args.location)
        self.existing_manifest: dict[str, Any] = {}
        if self.existing:
            try:
                self.existing_manifest = M.load_manifest(self.existing)
            except M.ManifestError:
                self.existing = None
        self.flow_name = flow or ("repair" if args.repair else "uninstall" if args.uninstall else
                                  "modify" if (args.modify and self.existing) else "install")
        self.setup_style()
        root.title(f"{PRODUCT} Setup")
        root.geometry("820x600")
        root.minsize(760, 560)
        root.configure(background=self.bg)
        self.build_chrome()
        self.pages: dict[str, Page] = {}
        self.index = 0
        self.flow = list(FLOWS[self.flow_name])
        self.build_pages()
        root.protocol("WM_DELETE_WINDOW", self.on_cancel)
        self.show(0)
        self._after = root.after(50, self.poll)
        root.bind("<Destroy>", self._on_destroy, add="+")

    def _on_destroy(self, event: tk.Event) -> None:
        if event.widget is self.root and self._after:
            try:
                self.root.after_cancel(self._after)
            except tk.TclError:
                pass
            self._after = None

    # ----------------------------------------------------------- style --
    def setup_style(self) -> None:
        st = ttk.Style(self.root)
        names = st.theme_names()
        native = {"win32": "vista", "darwin": "aqua"}.get(sys.platform)
        st.theme_use(native if native in names else "clam")
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont"):
            try:
                f = tkfont.nametofont(name)
                if f.cget("size") < 10 and f.cget("size") > 0:
                    f.configure(size=10)
            except tk.TclError:
                pass
        self.bg = st.lookup("TFrame", "background") or "#f3f4f6"
        if st.theme_use() == "clam":
            self.bg = "#f4f6f9"
            st.configure(".", background=self.bg)
            st.configure("TButton", padding=(14, 5))
            st.configure("Accent.TButton", background=ACCENT, foreground="white", bordercolor=ACCENT)
            st.map("Accent.TButton", background=[("disabled", "#9db7e3"), ("active", "#1d4fa3")],
                   foreground=[("disabled", "#eef2f9")])
            st.configure("Danger.TButton", background="#c0392b", foreground="white", bordercolor="#c0392b")
            st.map("Danger.TButton", background=[("disabled", "#e2a39c"), ("active", "#962d22")])
            st.configure("Treeview", rowheight=24, fieldbackground="#fbfcfd")
            st.configure("Treeview.Heading", font=("TkDefaultFont", 10, "bold"))
            st.configure("TLabelframe", background=self.bg, bordercolor="#d5dbe3")
            for w in ("TCheckbutton", "TRadiobutton"):
                st.configure(w, indicatorbackground="#ffffff", indicatorforeground=ACCENT, focuscolor=self.bg)
                st.map(w, indicatorbackground=[("disabled", "#eef0f3"), ("pressed", "#dfe8f7")])
        else:
            st.configure("Accent.TButton")
            st.configure("Danger.TButton")
        card = self.bg
        st.configure("Body.TFrame", background=self.bg)
        st.configure("Card.TFrame", background=card)
        st.configure("Card.TLabelframe", background=card)
        st.configure("Card.TLabelframe.Label", background=card, font=("TkDefaultFont", 10, "bold"))
        for s, extra in (("Body.TLabel", {}), ("Card.TLabel", {}), ("Muted.TLabel", {"foreground": MUTED_FG}),
                         ("CardMuted.TLabel", {"foreground": MUTED_FG}), ("Error.TLabel", {"foreground": FAIL_FG}),
                         ("Warn.TLabel", {"foreground": WARN_FG}),
                         ("Bold.TLabel", {"font": ("TkDefaultFont", 10, "bold")}),
                         ("H1.TLabel", {"font": ("TkDefaultFont", 16, "bold")}),
                         ("H2.TLabel", {"font": ("TkDefaultFont", 11, "bold")})):
            st.configure(s, background=self.bg, **extra)
        for s in ("Body.TCheckbutton", "Card.TCheckbutton", "Card.TRadiobutton"):
            st.configure(s, background=self.bg)
            st.map(s, background=[("disabled", self.bg), ("active", self.bg)])
        st.configure("Accent.Horizontal.TProgressbar", background=ACCENT, troughcolor="#e3e8ef", thickness=14)
        st.configure("Weak.Horizontal.TProgressbar", background=FAIL_FG, troughcolor="#e3e8ef", thickness=6)
        st.configure("Fair.Horizontal.TProgressbar", background=WARN_FG, troughcolor="#e3e8ef", thickness=6)
        st.configure("Strong.Horizontal.TProgressbar", background=OK_FG, troughcolor="#e3e8ef", thickness=6)
        st.configure("Report.Treeview", rowheight=24)

    def build_chrome(self) -> None:
        root = self.root
        self.header = tk.Frame(root, background=HEADER_BG)
        self.header.pack(fill="x", side="top")
        inner = tk.Frame(self.header, background=HEADER_BG)
        inner.pack(fill="x", padx=24, pady=(14, 12))
        top = tk.Frame(inner, background=HEADER_BG)
        top.pack(fill="x")
        ver = self.source.version if self.source else (self.existing_manifest.get("version") or "")
        tk.Label(top, text=f"{PRODUCT} {ver}", background=HEADER_BG, foreground=HEADER_FG,
                 font=("TkDefaultFont", 17, "bold")).pack(side="left")
        tk.Label(top, text=f"Setup {INSTALLER_VERSION}", background=HEADER_BG, foreground=HEADER_DIM,
                 font=("TkDefaultFont", 10)).pack(side="right", pady=(6, 0))
        self.sub_var = tk.StringVar()
        tk.Label(inner, textvariable=self.sub_var, background=HEADER_BG, foreground=HEADER_DONE, anchor="w",
                 font=("TkDefaultFont", 10), justify="left", wraplength=760).pack(fill="x", pady=(6, 0))
        strip = tk.Frame(root, background=CRUMB_BG)
        strip.pack(fill="x", side="top")
        self.steps_bar = tk.Frame(strip, background=CRUMB_BG, height=30)
        self.steps_bar.pack(fill="x", padx=24, pady=5)
        tk.Frame(root, background=ACCENT, height=3).pack(fill="x", side="top")
        # footer before the body: pack gives it its space first, so it is never squeezed out
        foot = ttk.Frame(root, padding=(24, 10), style="Body.TFrame")
        foot.pack(fill="x", side="bottom")
        ttk.Separator(root).pack(fill="x", side="bottom")
        self.body = ttk.Frame(root, style="Body.TFrame")
        self.body.pack(fill="both", expand=True, side="top")
        self.foot_note = ttk.Label(foot, text=f"Python {sys.version.split()[0]} · per-user install, no admin rights",
                                   style="Muted.TLabel")
        self.foot_note.pack(side="left")
        self.btn_cancel = ttk.Button(foot, text="Cancel", command=self.on_cancel)
        self.btn_cancel.pack(side="right")
        self.btn_next = ttk.Button(foot, text="Next ›", style="Accent.TButton", command=self.on_next)
        self.btn_next.pack(side="right", padx=(0, 10))
        self.btn_back = ttk.Button(foot, text="‹ Back", command=self.on_back)
        self.btn_back.pack(side="right", padx=(0, 6))

    def build_pages(self) -> None:
        classes = {"welcome": WelcomePage, "location": LocationPage, "components": ComponentsPage,
                   "progress": ProgressPage, "finish": FinishPage, "repair": RepairPage, "uninstall": UninstallPage}
        for key in self.flow:
            if key not in self.pages:
                self.pages[key] = classes[key](self)

    def draw_steps(self) -> None:
        for w in self.steps_bar.winfo_children():
            w.destroy()
        if len(self.flow) < 2:
            mode = {"repair": "Maintenance › Repair", "uninstall": "Maintenance › Uninstall"}.get(self.flow_name, "")
            tk.Label(self.steps_bar, text=mode, background=CRUMB_BG, foreground=HEADER_FG,
                     font=("TkDefaultFont", 10, "bold")).pack(side="left")
            return
        for i, key in enumerate(self.flow):
            if i:
                tk.Label(self.steps_bar, text="›", background=CRUMB_BG, foreground=HEADER_DIM,
                         font=("TkDefaultFont", 10)).pack(side="left", padx=8)
            cur = i == self.index
            fg = HEADER_FG if cur else (HEADER_DONE if i < self.index else HEADER_DIM)
            txt = ("✓ " if i < self.index else f"{i + 1}  ") + STEP_NAMES[key]
            tk.Label(self.steps_bar, text=txt, background=CRUMB_BG, foreground=fg,
                     font=("TkDefaultFont", 10, "bold" if cur else "normal")).pack(side="left")

    # ------------------------------------------------------ navigation --
    @property
    def current_key(self) -> str:
        return self.flow[self.index]

    @property
    def page(self) -> Page:
        return self.pages[self.current_key]

    def set_header(self, page: Page) -> None:
        self.sub_var.set(page.subtitle or "")

    def show(self, index: int) -> None:
        for p in self.pages.values():
            p.pack_forget()
        self.index = index
        page = self.page
        page.error_var.set("")
        page.pack(fill="both", expand=True)
        self.set_header(page)
        self.draw_steps()
        self.btn_next.configure(text=page.next_label, state="normal")
        self.btn_back.configure(state="normal" if index > 0 else "disabled")
        self.btn_cancel.configure(state="normal", text="Close" if self.current_key in ("repair", "uninstall") else "Cancel")
        if self.current_key in ("repair", "uninstall"):
            self.btn_next.pack_forget()
            self.btn_back.pack_forget()
        page.on_show()

    def switch_flow(self, name: str) -> None:
        self.flow_name = name
        self.flow = list(FLOWS[name])
        self.build_pages()
        if name in ("repair", "uninstall"):
            self.show(0)
        else:
            if "components" in self.pages and name == "modify":
                self.pages["components"].destroy()
                del self.pages["components"]
                self.build_pages()
            self.show(1)

    def on_next(self) -> None:
        page = self.page
        errs = page.validate()
        if errs:
            page.error_var.set("\n".join(errs))
            return
        page.error_var.set("")
        if self.current_key == "welcome" and self.existing:
            choice = page.maint_var.get()  # type: ignore[attr-defined]
            if choice in ("repair", "uninstall", "modify"):
                self.switch_flow(choice)
                return
        if self.current_key == "finish":
            page.finish()  # type: ignore[attr-defined]
            self.root.destroy()
            return
        if self.index + 1 < len(self.flow):
            self.show(self.index + 1)

    def on_back(self) -> None:
        if self.index > 0 and not self.busy:
            self.show(self.index - 1)

    def on_cancel(self) -> None:
        page = self.page
        handler = getattr(page, "request_cancel", None)
        if handler is not None and not handler():
            return
        if self.current_key in ("welcome", "location", "components") and not self.args.yes:
            if not self.ask("Exit Setup", f"Exit {PRODUCT} Setup? Nothing has been installed."):
                return
        self.root.destroy()

    # ---------------------------------------------------- data access --
    def components(self) -> list[str]:
        if "components" in self.pages:
            return self.pages["components"].components()  # type: ignore[attr-defined]
        return list(DEFAULT_COMPONENTS)

    def install_options(self) -> InstallOptions:
        comp = self.pages["components"]
        if self.flow_name == "modify" and self.existing:
            loc = Path(self.existing)
        else:
            loc = Path(str(P.normalize(self.pages["location"].path_var.get())))  # type: ignore[attr-defined]
        assert self.source is not None
        return InstallOptions(loc, self.source, comp.components(), desktop_shortcut=comp.desktop_var.get(),  # type: ignore[attr-defined]
                              menu_entry=comp.menu_var.get(), run_init=comp.init_var.get(),  # type: ignore[attr-defined]
                              admin_user=comp.user_var.get().strip() if comp.init_var.get() else "",  # type: ignore[attr-defined]
                              admin_password=comp.pw_var.get() if comp.init_var.get() else "",  # type: ignore[attr-defined]
                              reuse_site_packages=bool(self.args.reuse_site_packages))

    # ---------------------------------------------------------- worker --
    def start_worker(self, fn: Callable[[], Any]) -> threading.Thread:
        self.busy = True

        def target() -> None:
            try:
                fn()
            except Exception as e:  # noqa: BLE001 - shown in the UI
                self.events.put({"type": "log", "line": f"ERROR: {type(e).__name__}: {e}"})
                self.events.put({"type": "worker_error", "error": str(e)})
        t = threading.Thread(target=target, daemon=True)
        t.start()
        return t

    def poll(self) -> None:
        try:
            for _ in range(400):            # bounded batch keeps the UI responsive during pip floods
                ev = self.events.get_nowait()
                if ev["type"] == "worker_error":
                    self.busy = False
                    self.page.error_var.set(ev["error"])
                    for b in ("btn_check", "btn_repair"):
                        if hasattr(self.page, b):
                            getattr(self.page, b).configure(state="normal")
                    continue
                handler = getattr(self.page, "handle", None)
                if handler is not None:
                    handler(ev)
        except queue.Empty:
            pass
        try:
            self._after = self.root.after(50, self.poll)
        except tk.TclError:
            self._after = None


def run_gui(args: argparse.Namespace) -> int:
    root = tk.Tk()
    App(root, args)
    root.mainloop()
    return 0
