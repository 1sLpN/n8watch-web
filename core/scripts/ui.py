"""Console output for n8watch run.

Terminal: header, numbered steps, short commands with a running timer, summary at the end.
run.log:  always complete and without colours (full commands with timestamps).
Colours only in a terminal; off with NO_COLOR=1 or when redirected to a file. Full commands in the terminal with -v.
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path
from datetime import datetime

STATUS_LABEL = {"OPEN": "open", "REVIEW": "review", "RESOLVED": "no finding", "INFO": "info",
                "MANUAL": "manual", "NOT_CHECKED": "not checked", "ERROR": "error"}

# Logo (fonts: figlet "ANSI Shadow" and "Calvin S", embedded – no dependency); moon on the left, the 8 in moon yellow
LOGO = [   # n · 8 lying on its side (infinity = check cycle) · watch
    ('███╗   ██╗', ' ██████╗     ██████╗ ', '██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗'),
    ('████╗  ██║', '██╔════██╗ ██╔════██╗', '██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║'),
    ('██╔██╗ ██║', '██║      ██╗      ██║', '██║ █╗ ██║███████║   ██║   ██║     ███████║'),
    ('██║╚██╗██║', '██║    ██╔╝██╗    ██║', '██║███╗██║██╔══██║   ██║   ██║     ██╔══██║'),
    ('██║ ╚████║', '╚██████╔╝   ╚██████╔╝', '╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║'),
    ('╚═╝  ╚═══╝', ' ╚═════╝     ╚═════╝ ', ' ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝'),
]
MOON = ['    ▄▄███▀▀', '   ▄██▀    ', ' ▐██▌    * ', ' ▐██▌      ', '  ▀██▄   · ', '    ▀▀███▄▄']
LOGO_SMALL = [
    ('┌┐┌', '╭─╮ ╭─╮', '┬ ┬┌─┐┌┬┐┌─┐┬ ┬'),
    ('│││', '│  ╳  │', '│││├─┤ │ │  ├─┤'),
    ('┘└┘', '╰─╯ ╰─╯', '└┴┘┴ ┴ ┴ └─┘┴ ┴'),
]
LOGO_SHADES = ["38;5;51", "38;5;50", "38;5;44", "38;5;43", "38;5;37", "38;5;30"]


class UI:
    def __init__(self, logf, run_dir, verbose: bool = False):
        self.logf = logf
        self.run_dir = str(run_dir)
        self.verbose = verbose
        self.tty = sys.stdout.isatty()
        self.color = self.tty and not os.environ.get("NO_COLOR")
        self.n_steps = 0
        self.i_step = 0
        self.t0 = time.time()
        self.t_step = None
        self._spin = None
        self._spin_stop = threading.Event()
        self._lock = threading.Lock()

    # ---- basics ---------------------------------------------------------------
    def c(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.color else s

    secrets: list = []                   # masked in the run log and on the terminal

    _CTRL = re.compile(r"\x1b(?!\[[0-9;]*m)|[\x00-\x08\x0b-\x1a\x1c-\x1f\x7f-\x9f]")   # everything but colours, tab, newline

    def _mask(self, msg: str) -> str:
        msg = self._CTRL.sub("?", msg)       # names reported by devices must not control the terminal
        for sec in self.secrets:
            if sec:
                msg = msg.replace(sec, "********")
        return msg

    def file(self, msg: str):
        msg = self._mask(msg)
        self.logf.write(f"{datetime.now():%H:%M:%S} {msg}\n")
        self.logf.flush()

    def out(self, s: str = ""):
        s = self._mask(s)
        with self._lock:
            if self._spin and self.tty:
                sys.stdout.write("\r\033[2K")
            print(s, flush=True)

    @staticmethod
    def dur(sec: float) -> str:
        sec = int(sec)
        return f"{sec // 3600}:{sec % 3600 // 60:02d}:{sec % 60:02d}" if sec >= 3600 else f"{sec // 60}:{sec % 60:02d}"

    def width(self) -> int:
        return max(60, min(shutil.get_terminal_size((100, 20)).columns, 160))

    # ---- general messages (compatible with log()) ------------------------------
    def log(self, msg: str):
        """Free text. "  ! …" = warning, "   …" = detail line."""
        self.file(msg)
        s = msg.rstrip()
        if s.lstrip().startswith("! "):
            self.out("    " + self.c("33", "! " + s.lstrip()[2:]))
        elif s.startswith("   "):
            self.out("    " + self.c("2", "· ") + s.strip())
        else:
            self.out("  " + s)

    def warn(self, msg: str):
        self.file("! " + msg)
        self.out("  " + self.c("33", "! " + msg))

    # ---- header ----------------------------------------------------------------
    def banner(self, run: str, steps: list[str], targets: list[str], test: bool, scope_n: int):
        self.n_steps = len(steps)
        self.file(f"Start run {run} · steps: {', '.join(steps)}" + (f" · targets: {', '.join(targets)}" if targets else ""))
        w = min(self.width(), 100)
        self.out()
        cols = self.width()
        if cols >= 96:
            for i, (n, eight, txt) in enumerate(LOGO):
                y = "38;5;229" if i < 5 else "38;5;186"
                self.out("  " + self.c("38;5;229", MOON[i]) + "  " + self.c(LOGO_SHADES[i], n) + " " + self.c(y, eight) + " " + self.c(LOGO_SHADES[i], txt))
            self.out(" " * 15 + self.c("2", "// scans while you sleep · read-only network audit · again and again"))
        else:
            for i, (n, eight, txt) in enumerate(LOGO_SMALL):
                self.out("  " + self.c("38;5;229", "☾ " if i == 0 else "  ") + self.c(LOGO_SHADES[i * 2], n) + " " + self.c("38;5;229", eight) + " " + self.c(LOGO_SHADES[i * 2], txt))
            self.out("    " + self.c("2", "// scans while you sleep"))
        self.out()
        self.out(self.c("2", "─" * w))
        rows = [("Run", run + (self.c("33", "  (test run – does not count as a previous run)") if test else "")),
                ("Targets", ", ".join(targets) if targets else f"whole scope ({scope_n} networks)"),
                ("Steps", f"{len(steps)}: {', '.join(steps)}"),
                ("Output", self.run_dir)]
        for k, v in rows:
            self.out(f"  {self.c('2', f'{k:<9}')} {v}")
        self.out(self.c("2", "─" * w))

    # ---- steps ----------------------------------------------------------------
    def step(self, name: str, what: str):
        self.i_step += 1
        self.t_step = time.time()
        self.file(f"── Step {name}: {what}")
        num = f"[{self.i_step}/{self.n_steps}]" if self.n_steps else "[·]"
        self.out()
        self.out(f"{self.c('1;36', num)} {self.c('1', name.upper())}  {self.c('2', what)}")

    def result(self, name: str, lines: list[str]):
        """Result of a step that ran in parallel (listen), at the end."""
        self.file(f"── Result {name}")
        self.out()
        self.out(f"{self.c('1;36', '[∥]')} {self.c('1', name.upper())}  {self.c('2', 'result (ran in parallel)')}")
        for ln in lines:
            self.file("   " + ln)
            self.out("    " + self.c("36", "› ") + ln)

    def step_skipped(self, name: str, why: str):
        self.i_step += 1
        self.file(f"── Step {name} skipped: {why}")
        num = f"[{self.i_step}/{self.n_steps}]" if self.n_steps else "[·]"
        self.out()
        self.out(f"{self.c('2', num)} {self.c('2', name.upper())}  {self.c('33', 'skipped')} {self.c('2', '– ' + why)}")

    def step_end(self, lines: list[str]):
        for ln in lines:
            self.file("   " + ln)
            self.out("    " + self.c("36", "› ") + ln)
        if self.t_step:
            d = time.time() - self.t_step
            self.file(f"   duration {self.dur(d)}")
            if d >= 5:
                self.out("    " + self.c("2", f"⏱ {self.dur(d)}"))
            self.t_step = None

    # ---- commands with a running timer ---------------------------------------------
    def _short(self, shown: str) -> str:
        s = shown.replace(self.run_dir + "/raw/", "").replace(self.run_dir + "/", "")
        if self.verbose:
            return s
        maxw = self.width() - 10
        return s if len(s) <= maxw else s[:maxw - 1] + "…"

    def cmd_start(self, name: str, shown: str):
        self.file("$ " + shown)
        self.out("    " + self.c("2", "$ " + self._short(shown)))
        self.progress_text = ""
        if self.tty:
            self._spin_stop.clear()
            t0 = time.time()

            def spin():
                frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
                i = 0
                while not self._spin_stop.wait(0.12):
                    with self._lock:
                        sys.stdout.write(f"\r\033[2K    {self.c('36', frames[i % len(frames)])} "
                                         f"{self.c('2', name + ' running …')} {self.dur(time.time() - t0)}"
                                         + (f"  {self.c('36', self.progress_text)}" if self.progress_text else ""))
                        sys.stdout.flush()
                    i += 1
            self._spin = threading.Thread(target=spin, daemon=True)
            self._spin.start()

    def cmd_progress(self, text: str):
        """Progress of a running command (e.g. nmap stats) next to the spinner; without a terminal into the log."""
        if text and text != getattr(self, "progress_text", ""):
            self.progress_text = text
            if not self.tty:
                self.file("  … " + text)

    def cmd_end(self, name: str, secs: float, ok: bool = True, note: str = ""):
        if self._spin:
            self._spin_stop.set()
            self._spin.join(timeout=1)
            self._spin = None
            if self.tty:
                sys.stdout.write("\r\033[2K")
                sys.stdout.flush()
        self.file(f"  {'ok' if ok else 'FAILED'} {name} ({self.dur(secs)}){' – ' + note if note else ''}")
        if not ok or secs >= 5:
            mark = self.c("32", "✓") if ok else self.c("31", "✗")
            self.out(f"    {mark} {self.c('2', name)} {self.c('2', self.dur(secs))}" + (f"  {self.c('31', note)}" if note else ""))

    # ---- summary --------------------------------------------------------------
    def finish(self, findings: list[dict], hosts: int, report: str | None, result: str, titles: dict | None = None):
        cnt: dict = {}
        for f in findings:
            cnt[f["status"]] = cnt.get(f["status"], 0) + 1
        self.file(f"Finished after {self.dur(time.time() - self.t0)} · " + ", ".join(f"{k} {v}" for k, v in cnt.items()))
        w = min(self.width(), 100)
        self.out()
        self.out(self.c("2", "─" * w))
        self.out(f"{self.c('1;32', '✓ done')} after {self.dur(time.time() - self.t0)} · {hosts} hosts checked")
        parts = []
        for st, code in (("OPEN", "1;31"), ("REVIEW", "1;33"), ("RESOLVED", "32"), ("MANUAL", "2"),
                         ("NOT_CHECKED", "2"), ("ERROR", "35")):
            if cnt.get(st):
                parts.append(self.c(code, f"{cnt[st]} {STATUS_LABEL[st]}"))
        self.out("  " + "  ·  ".join(parts))
        opn = [f for f in findings if f["status"] == "OPEN"]
        for f in opn[:8]:
            t = (titles or {}).get(f["id"], "")
            self.out(f"    {self.c('31', '●')} {f['id']}  {t}  {self.c('2', str(sum(not str(x).endswith('(not verified)') for x in f.get('affected') or [])) + ' affected')}")
        if len(opn) > 8:
            self.out(self.c("2", f"    … and {len(opn) - 8} more"))
        if report:
            self.out(f"  {self.c('2', 'Report  ')} {self.c('1', report)}")
        self.out(f"  {self.c('2', 'Raw data')} {result}")
        res_json = str(Path(result).parent / "result.json") if str(result).endswith("raw") else ""
        if res_json:   # machine-readable line: the web console worker finds the run by it
            self.out(f"  {self.c('2', 'Result  ')} {res_json}")
        self.out(self.c("2", "─" * w))
