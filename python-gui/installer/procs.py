"""Subprocess runner: list arguments only (never a shell), live line-by-line output, safe cancellation."""

from __future__ import annotations

import os
import subprocess  # nosec B404 - fixed argv lists, never shell=True
import sys
import threading
from dataclasses import dataclass, field
from typing import Callable, Mapping, Sequence


class Cancelled(Exception):
    """The user pressed Cancel."""


class CommandError(RuntimeError):
    def __init__(self, cmd: Sequence[str], returncode: int, tail: list[str]):
        self.cmd, self.returncode, self.tail = list(cmd), returncode, tail
        last = "\n".join(tail[-15:])
        super().__init__(f"command failed with exit code {returncode}: {display_cmd(cmd)}" + (f"\n{last}" if last else ""))


@dataclass
class Result:
    returncode: int
    lines: list[str] = field(default_factory=list)

    @property
    def output(self) -> str:
        return "\n".join(self.lines)


def display_cmd(cmd: Sequence[str]) -> str:
    """Readable command line for the log (arguments never contain secrets: passwords go via stdin/env)."""
    if sys.platform == "win32":
        return subprocess.list2cmdline([str(c) for c in cmd])
    import shlex
    return " ".join(shlex.quote(str(c)) for c in cmd)


def creation_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0


class Runner:
    """Runs commands, streaming each output line to ``log``. ``cancel`` (a threading.Event) terminates
    the running process (terminate, then kill after a grace period) and raises :class:`Cancelled`."""

    def __init__(self, log: Callable[[str], None] | None = None, cancel: threading.Event | None = None):
        self.log = log or (lambda line: None)
        self.cancel = cancel or threading.Event()

    def check_cancel(self) -> None:
        if self.cancel.is_set():
            raise Cancelled()

    def run(self, cmd: Sequence[str | os.PathLike], *, cwd: str | os.PathLike | None = None,
            env: Mapping[str, str] | None = None, input_text: str | None = None, check: bool = True,
            timeout: float | None = None, echo: bool = True, quiet_output: bool = False) -> Result:
        """``input_text`` is written to stdin and never logged. ``quiet_output`` collects the output
        without logging it (e.g. JSON reports that are summarised instead)."""
        self.check_cancel()
        argv = [os.fspath(c) for c in cmd]
        if echo:
            self.log("$ " + display_cmd(argv))
        full_env = dict(os.environ if env is None else env)
        full_env.setdefault("PYTHONUNBUFFERED", "1")
        full_env.setdefault("PYTHONIOENCODING", "utf-8")
        full_env.setdefault("PIP_DISABLE_PIP_VERSION_CHECK", "1")
        proc = subprocess.Popen(  # nosec B603 - argv list, no shell
            argv, cwd=os.fspath(cwd) if cwd else None, env=full_env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace", bufsize=1, creationflags=creation_flags())
        if input_text is not None:
            def feed() -> None:
                try:
                    assert proc.stdin is not None
                    proc.stdin.write(input_text)
                    proc.stdin.close()
                except (OSError, ValueError):
                    pass
            threading.Thread(target=feed, daemon=True).start()
        state = {"cancelled": False, "timed_out": False}
        done = threading.Event()

        def watch() -> None:
            waited = 0.0
            while not done.is_set():
                if self.cancel.wait(0.2):
                    state["cancelled"] = True
                    break
                waited += 0.2
                if timeout and waited > timeout:
                    state["timed_out"] = True
                    break
            else:
                return
            _stop(proc)

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        lines: list[str] = []
        try:
            assert proc.stdout is not None
            for raw in proc.stdout:
                line = raw.rstrip("\r\n")
                lines.append(line)
                if not quiet_output:
                    self.log(line)
            rc = proc.wait()
        finally:
            done.set()
            watcher.join(timeout=10)
        if state["cancelled"]:
            raise Cancelled()
        if state["timed_out"]:
            raise CommandError(argv, -1, lines + [f"timed out after {timeout:.0f} s"])
        if check and rc != 0:
            raise CommandError(argv, rc, lines)
        return Result(rc, lines)


def _stop(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
    except OSError:
        pass
