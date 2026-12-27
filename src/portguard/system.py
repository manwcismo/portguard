"""Talking to the operating system: collect sockets, memory, kill.

All subprocess calls go through an injectable ``runner`` so tests never
touch real processes. A runner takes a command list and returns stdout
text (raising ``OSError``/``subprocess.SubprocessError`` on failure).
"""

from __future__ import annotations

import csv
import io
import os
import platform
import re
import signal
import subprocess
from collections.abc import Callable

from .parsers import PortEntry, dedupe, filter_listening, parse_auto

Runner = Callable[[list[str]], str]


def default_runner(cmd: list[str]) -> str:
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=15, check=False
    )
    if proc.returncode != 0 and not proc.stdout:
        raise OSError(f"{cmd[0]} failed: {proc.stderr.strip() or proc.returncode}")
    return proc.stdout


def collect_commands(system: str | None = None) -> list[tuple[list[str], str]]:
    """Commands to run per platform, as (argv, parser-format) pairs."""
    system = system or platform.system()
    if system == "Windows":
        return [(["netstat", "-ano"], "netstat")]
    if system == "Darwin":
        return [
            (["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], "lsof"),
            (["lsof", "-nP", "-iUDP"], "lsof"),
        ]
    # Linux and other Unix: prefer ss, fall back to netstat (handled by caller)
    return [(["ss", "-tulnp"], "ss")]


def collect(
    runner: Runner = default_runner, system: str | None = None
) -> list[PortEntry]:
    """List listening ports on this machine."""
    system = system or platform.system()
    entries: list[PortEntry] = []
    errors: list[str] = []
    succeeded = False
    for cmd, fmt in collect_commands(system):
        try:
            entries.extend(parse_auto(runner(cmd), fmt))
            succeeded = True
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
    if not succeeded and system not in ("Windows", "Darwin"):
        # ss missing (minimal containers): try netstat before giving up.
        # Only when ss actually failed -- a successful ss that found no
        # listening ports is a valid empty result, not a reason to fall
        # back (or to error out when netstat is also absent).
        try:
            entries = parse_auto(runner(["netstat", "-tulnp"]), "netstat")
            succeeded = True
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
    if not succeeded:
        raise OSError("; ".join(errors))
    return dedupe(filter_listening(entries))


# --------------------------------------------------------------------------
# Memory usage (RSS, in KiB)
# --------------------------------------------------------------------------

def parse_ps_rss(text: str) -> int | None:
    """Parse ``ps -o rss= -p <pid>`` output (KiB)."""
    text = text.strip()
    return int(text) if text.isdigit() else None


def parse_tasklist_csv(text: str) -> int | None:
    """Parse Windows ``tasklist /FO CSV`` output; memory column -> KiB.

    Rows look like: "python.exe","1234","Console","1","45,678 K"
    """
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 5:
            m = re.search(r"([\d,]+)\s*K", row[4])
            if m:
                return int(m.group(1).replace(",", ""))
    return None


def parse_proc_status(text: str) -> int | None:
    """Parse Linux ``/proc/<pid>/status``; VmRSS line -> KiB."""
    m = re.search(r"^VmRSS:\s+(\d+)\s*kB", text, re.MULTILINE)
    return int(m.group(1)) if m else None


def memory_kb(
    pid: int,
    runner: Runner = default_runner,
    system: str | None = None,
) -> int | None:
    """Resident memory of ``pid`` in KiB, or None when unknown."""
    system = system or platform.system()
    try:
        if system == "Windows":
            out = runner(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"]
            )
            return parse_tasklist_csv(out)
        if system == "Linux":
            with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
                return parse_proc_status(fh.read())
        return parse_ps_rss(runner(["ps", "-o", "rss=", "-p", str(pid)]))
    except (OSError, subprocess.SubprocessError):
        return None


def enrich_memory(
    entries: list[PortEntry],
    runner: Runner = default_runner,
    system: str | None = None,
) -> list[PortEntry]:
    """Fill ``memory_kb`` on each entry (one lookup per unique PID)."""
    cache: dict[int, int | None] = {}
    for e in entries:
        if e.pid is None:
            continue
        if e.pid not in cache:
            cache[e.pid] = memory_kb(e.pid, runner=runner, system=system)
        e.memory_kb = cache[e.pid]
    return entries


def sort_entries(entries: list[PortEntry], key: str) -> list[PortEntry]:
    """Sort by "port", "memory" (desc, unknown last), "pid" or "process"."""
    if key == "port":
        return sorted(entries, key=lambda e: (e.local_port, e.protocol))
    if key == "memory":
        return sorted(
            entries,
            key=lambda e: (
                e.memory_kb is None,
                -(e.memory_kb or 0),
                e.local_port,
            ),
        )
    if key == "pid":
        return sorted(entries, key=lambda e: (e.pid is None, e.pid or 0))
    if key == "process":
        return sorted(entries, key=lambda e: (e.process.lower(), e.local_port))
    raise ValueError(f"unknown sort key: {key!r}")


# --------------------------------------------------------------------------
# Terminating a process
# --------------------------------------------------------------------------

class KillRefused(Exception):
    """Raised when portguard refuses to kill a PID for safety."""


def check_killable(pid: int) -> None:
    if pid <= 1:
        raise KillRefused(f"refusing to kill PID {pid} (system process)")
    if pid == os.getpid():
        raise KillRefused("refusing to kill portguard itself")


def terminate(
    pid: int,
    force: bool = False,
    runner: Runner = default_runner,
    system: str | None = None,
) -> None:
    """Terminate ``pid``. Graceful by default, ``force`` = SIGKILL /F."""
    check_killable(pid)
    system = system or platform.system()
    if system == "Windows":
        cmd = ["taskkill", "/PID", str(pid)]
        if force:
            cmd.append("/F")
        runner(cmd)
    else:
        os.kill(pid, signal.SIGKILL if force else signal.SIGTERM)
