"""`vibeaudit watch`: re-scan a project whenever a file changes and print what appeared or went away.

The Project is kept between scans. `Project.refresh()` keeps every unchanged file with what the scanners
cached for it (text, parse trees, lexer views, exported names), and a StepMemo replays the findings of
per-file steps whose inputs did not change (guard.REPLAYABLE). Steps that build project-wide state (routes,
call graphs) run on every scan, so the result is always the same as a fresh `vibeaudit scan`.
The settings are read again on every poll: when they change, the project starts over with the new ones.

Known limits: polling with os.stat every --interval seconds (no inotify/FSEvents dependency); the JS and Python
check steps re-run on every change, which bounds the speed-up (about 35% on a 300-file repo). Making them
replayable needs a fingerprint of the project-wide state they read (call graph, auth mounts).
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, TextIO

from .files import Project
from .guard import StepMemo
from .model import Finding
from .report import printable
from .scanner import Options, scan


def _line(f: Finding) -> str:
    preview = " (preview)" if f.preview else ""
    return printable(f"{f.severity:8} {f.rule_id:8} {f.file}:{f.line}  {f.title}{preview}")


class Watcher:
    def __init__(self, root: str, opts: Options, options: Optional[Callable[[], Options]] = None):
        """`options` reads the settings again (main_options): an edited config file then applies from the next scan."""
        self.root = root
        self.opts = opts
        self.options = options
        self.config_error = ""
        self.project = self._project()
        self.findings: Dict[str, Finding] = {}
        self.routes: List = []

    def _project(self) -> Project:
        project = Project(Path(self.root), self.opts.excludes, self.opts.max_file_bytes, ignore_file=not self.opts.no_config)
        project.step_memo = StepMemo()
        return project

    def scan(self) -> "tuple[List[Finding], List[Finding], float]":
        """Scan (again); returns the findings that appeared, those that went away, and the seconds it took."""
        t = time.perf_counter()
        res = scan(self.root, self.opts, self.project)
        self.routes = list(res.routes)
        now = {f.fingerprint: f for f in res.findings}
        added = [f for k, f in now.items() if k not in self.findings]
        gone = [f for k, f in self.findings.items() if k not in now]
        self.findings = now
        return added, gone, time.perf_counter() - t

    def changed(self) -> List[str]:
        changed = self.project.refresh()
        if self.options is not None:
            from .config import ConfigError

            try:
                opts = self.options()
                self.config_error = ""
            except (ConfigError, OSError) as e:  # half-written or broken: keep the last good settings, say so
                opts, self.config_error = self.opts, str(e)
            if opts != self.opts:
                self.opts, overlays = opts, self.project.overlays
                self.project = self._project()  # excludes and trusted helpers changed: nothing is reused
                if overlays:
                    self.project.overlays = overlays
                    self.project.refresh()
                changed = changed or {"settings"}
        return sorted(changed)


def run(root: str, opts: Options, out: TextIO, interval: float = 1.0,
        keep_going: Callable[[], bool] = lambda: True, sleep: Callable[[float], None] = time.sleep,
        options: Optional[Callable[[], Options]] = None) -> int:
    w = Watcher(root, opts, options)
    try:
        added, _gone, took = w.scan()
        for f in sorted(added, key=lambda f: (f.file, f.line)):
            out.write(_line(f) + "\n")
        out.write(f"vibeaudit: {len(w.findings)} findings in {printable(str(w.project.root))} ({took * 1000:.0f} ms). "
                  f"Watching for changes; press Ctrl+C to stop.\n")
        out.flush()
        error = ""
        while keep_going():
            sleep(interval)
            changed = w.changed()
            if w.config_error != error:
                error = w.config_error
                if error:
                    out.write(f"\nvibeaudit: {printable(error)} (still using the last good settings)\n")
                    out.flush()
            if not changed:
                continue
            added, gone, took = w.scan()
            what = ", ".join(changed[:3]) + (f" and {len(changed) - 3} more" if len(changed) > 3 else "")
            out.write(f"\nchanged: {printable(what)}\n")
            for f in sorted(added, key=lambda f: (f.file, f.line)):
                out.write("+ " + _line(f) + "\n")
            for f in sorted(gone, key=lambda f: (f.file, f.line)):
                out.write("- " + _line(f) + "\n")
            out.write(f"vibeaudit: {len(w.findings)} findings, {len(added)} new, {len(gone)} fixed "
                      f"(re-scan {took * 1000:.0f} ms)\n")
            out.flush()
    except KeyboardInterrupt:
        pass
    return 0


def main_options(path: str, config: Optional[str], excludes: List[str], min_severity: Optional[str]) -> Options:
    from .config import project_options

    overrides = {"offline": True, "external": "none"}
    if min_severity:
        overrides["min_severity"] = min_severity
    opts = project_options(path, config, **overrides)
    opts.excludes += excludes
    return opts
