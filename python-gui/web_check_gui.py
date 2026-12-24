#!/usr/bin/env python3
"""
PyWebCheck - a GUI website OSINT tool (tkinter, standard library only).

Run:  python web_check_gui.py
"""

from __future__ import annotations

import json
import queue
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from osint_checks import CHECKS, Target

APP_NAME = "PyWebCheck - Website OSINT"


def pretty(value, indent: int = 0) -> str:
    """Render nested dicts/lists as readable indented text."""
    pad = "  " * indent
    if isinstance(value, dict):
        if not value:
            return pad + "(empty)"
        lines = []
        for k, v in value.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:")
                lines.append(pretty(v, indent + 1))
            else:
                lines.append(f"{pad}{k}: {v if not isinstance(v, (dict, list)) else '(empty)'}")
        return "\n".join(lines)
    if isinstance(value, list):
        if not value:
            return pad + "(none)"
        return "\n".join(
            pretty(v, indent) if isinstance(v, (dict, list)) else f"{pad}- {v}" for v in value)
    return f"{pad}{value}"


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1100x720")
        self.minsize(820, 520)

        self.results: dict = {}
        self.events: queue.Queue = queue.Queue()
        self.running = False
        self.check_vars = {k: tk.BooleanVar(value=(k != "ports")) for k in CHECKS}

        self._style()
        self._build()
        self.after(100, self._drain_events)

    # ------------------------------------------------------------------ UI --
    def _style(self):
        s = ttk.Style(self)
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass
        s.configure("Status.TLabel", foreground="#555")
        s.configure("Title.TLabel", font=("Segoe UI", 14, "bold"))
        s.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))

    def _build(self):
        # --- top bar
        top = ttk.Frame(self, padding=(10, 10, 10, 4))
        top.pack(fill="x")
        ttk.Label(top, text="Target:", style="Title.TLabel").pack(side="left")
        self.url_var = tk.StringVar()
        entry = ttk.Entry(top, textvariable=self.url_var, font=("Consolas", 12))
        entry.pack(side="left", fill="x", expand=True, padx=8)
        entry.bind("<Return>", lambda _e: self.start_scan())
        entry.focus_set()
        self.scan_btn = ttk.Button(top, text="Scan", style="Accent.TButton", command=self.start_scan)
        self.scan_btn.pack(side="left")
        ttk.Button(top, text="Export JSON", command=self.export_json).pack(side="left", padx=(6, 0))
        ttk.Button(top, text="Export TXT", command=self.export_txt).pack(side="left", padx=(6, 0))

        # --- body: checklist (left) + results notebook (right)
        body = ttk.PanedWindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=10, pady=4)

        left = ttk.LabelFrame(body, text="Checks", padding=8)
        body.add(left, weight=0)
        for key, (label, _fn) in CHECKS.items():
            ttk.Checkbutton(left, text=label, variable=self.check_vars[key]).pack(anchor="w", pady=1)
        ttk.Separator(left).pack(fill="x", pady=6)
        row = ttk.Frame(left)
        row.pack(fill="x")
        ttk.Button(row, text="All", width=6, command=lambda: self._set_all(True)).pack(side="left")
        ttk.Button(row, text="None", width=6, command=lambda: self._set_all(False)).pack(side="left", padx=4)

        # Summary list showing status per check
        ttk.Label(left, text="Status").pack(anchor="w", pady=(10, 2))
        self.status_tree = ttk.Treeview(left, columns=("state", "time"), show="tree headings", height=14)
        self.status_tree.heading("#0", text="Check")
        self.status_tree.heading("state", text="State")
        self.status_tree.heading("time", text="s")
        self.status_tree.column("#0", width=130)
        self.status_tree.column("state", width=60, anchor="center")
        self.status_tree.column("time", width=40, anchor="e")
        self.status_tree.tag_configure("ok", foreground="#1a7f37")
        self.status_tree.tag_configure("err", foreground="#cf222e")
        self.status_tree.tag_configure("run", foreground="#9a6700")
        self.status_tree.pack(fill="both", expand=True)
        self.status_tree.bind("<<TreeviewSelect>>", self._jump_to_tab)

        right = ttk.Frame(body)
        body.add(right, weight=1)
        self.nb = ttk.Notebook(right)
        self.nb.pack(fill="both", expand=True)
        self.tabs: dict[str, ScrolledText] = {}

        # --- footer
        foot = ttk.Frame(self, padding=(10, 2, 10, 8))
        foot.pack(fill="x")
        self.progress = ttk.Progressbar(foot, mode="determinate", length=260)
        self.progress.pack(side="right")
        self.status_var = tk.StringVar(value="Enter a domain or URL (e.g. example.com) and press Scan.")
        ttk.Label(foot, textvariable=self.status_var, style="Status.TLabel").pack(side="left")

    def _set_all(self, value: bool):
        for v in self.check_vars.values():
            v.set(value)

    def _tab(self, key: str) -> ScrolledText:
        if key not in self.tabs:
            frame = ttk.Frame(self.nb)
            txt = ScrolledText(frame, wrap="word", font=("Consolas", 10), relief="flat", padx=8, pady=6)
            txt.pack(fill="both", expand=True)
            txt.tag_configure("err", foreground="#cf222e")
            txt.tag_configure("hdr", font=("Consolas", 11, "bold"))
            self.nb.add(frame, text=CHECKS[key][0])
            self.tabs[key] = txt
        return self.tabs[key]

    def _jump_to_tab(self, _e=None):
        sel = self.status_tree.selection()
        if sel and sel[0] in self.tabs:
            self.nb.select(self.tabs[sel[0]].master)

    # --------------------------------------------------------------- scan --
    def start_scan(self):
        if self.running:
            return
        try:
            target = Target.parse(self.url_var.get())
        except ValueError as e:
            messagebox.showerror(APP_NAME, str(e))
            return
        selected = [k for k, v in self.check_vars.items() if v.get()]
        if not selected:
            messagebox.showwarning(APP_NAME, "Select at least one check.")
            return
        if "ports" in selected and not messagebox.askyesno(
                APP_NAME, "The port scan connects to common ports on the target.\n"
                          "Only scan hosts you own or are authorised to test.\n\nContinue?"):
            selected.remove("ports")
            if not selected:
                return

        # Reset UI
        for tab in list(self.tabs.values()):
            self.nb.forget(tab.master)
        self.tabs.clear()
        self.status_tree.delete(*self.status_tree.get_children())
        self.results = {"target": target.url, "host": target.host,
                        "scanned_at": time.strftime("%Y-%m-%d %H:%M:%S"), "checks": {}}
        for k in selected:
            self._tab(k).insert("end", "Running...\n")
            self.status_tree.insert("", "end", iid=k, text=CHECKS[k][0], values=("...", ""), tags=("run",))

        self.running = True
        self.scan_btn.configure(state="disabled")
        self.progress.configure(maximum=len(selected), value=0)
        self.status_var.set(f"Scanning {target.host} ...")
        threading.Thread(target=self._worker, args=(target, selected), daemon=True).start()

    def _worker(self, target: Target, selected: list[str]):
        def run(key):
            start = time.perf_counter()
            try:
                data, err = CHECKS[key][1](target), None
            except Exception as e:  # noqa: BLE001 - surface any failure in the UI
                data, err = None, f"{type(e).__name__}: {e}"
            self.events.put(("result", key, data, err, time.perf_counter() - start))

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(run, selected))
        self.events.put(("done",))

    def _drain_events(self):
        try:
            while True:
                ev = self.events.get_nowait()
                if ev[0] == "result":
                    self._show_result(*ev[1:])
                elif ev[0] == "done":
                    self.running = False
                    self.scan_btn.configure(state="normal")
                    ok = sum(1 for r in self.results["checks"].values() if r["error"] is None)
                    self.status_var.set(f"Done - {ok}/{len(self.results['checks'])} checks succeeded "
                                        f"for {self.results['host']}.")
        except queue.Empty:
            pass
        self.after(100, self._drain_events)

    def _show_result(self, key, data, err, secs):
        self.results["checks"][key] = {"data": data, "error": err, "seconds": round(secs, 2)}
        txt = self._tab(key)
        txt.configure(state="normal")
        txt.delete("1.0", "end")
        txt.insert("end", f"{CHECKS[key][0]}\n", "hdr")
        txt.insert("end", "-" * 60 + "\n")
        if err:
            txt.insert("end", f"Error: {err}\n", "err")
        else:
            txt.insert("end", pretty(data) + "\n")
        txt.configure(state="disabled")
        self.status_tree.item(key, values=("error" if err else "ok", f"{secs:.1f}"),
                              tags=("err" if err else "ok",))
        self.progress.step(1)

    # ------------------------------------------------------------- export --
    def _have_results(self) -> bool:
        if not self.results.get("checks"):
            messagebox.showinfo(APP_NAME, "Run a scan first.")
            return False
        return True

    def export_json(self):
        if not self._have_results():
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")],
                                            initialfile=f"{self.results['host']}-webcheck.json")
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(self.results, fh, indent=2, default=str)
            self.status_var.set(f"Saved {path}")

    def export_txt(self):
        if not self._have_results():
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text", "*.txt")],
                                            initialfile=f"{self.results['host']}-webcheck.txt")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"PyWebCheck report for {self.results['target']}\nScanned: {self.results['scanned_at']}\n\n")
            for key, r in self.results["checks"].items():
                fh.write(f"=== {CHECKS[key][0]} ({r['seconds']}s) ===\n")
                fh.write((f"Error: {r['error']}" if r["error"] else pretty(r["data"])) + "\n\n")
        self.status_var.set(f"Saved {path}")


if __name__ == "__main__":
    App().mainloop()
