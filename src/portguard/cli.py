"""Command line interface.

    portguard list [--port N] [--protocol tcp|udp] [--sort port|memory|pid|process] [--json]
    portguard check <port> [--json]
    portguard kill <port> [--yes] [--force]     # dry-run unless --yes
    portguard kill --pid <pid> [--yes] [--force]

``--input FILE`` (or ``-`` for stdin) parses saved netstat/ss/lsof output
instead of querying the live system -- handy for inspecting another
machine's output, and for tests.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys

from . import __version__
from .parsers import PortEntry, dedupe, filter_listening, parse_auto
from .system import (
    KillRefused,
    check_killable,
    collect,
    enrich_memory,
    sort_entries,
    terminate,
)


def _port(value: str) -> int:
    """argparse type: a TCP/UDP port number, 1-65535."""
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid port: {value!r}") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(
            f"port must be between 1 and 65535, got {port}"
        )
    return port


def _pid(value: str) -> int:
    """argparse type: a positive process ID."""
    try:
        pid = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid PID: {value!r}") from None
    if pid < 1:
        raise argparse.ArgumentTypeError(f"PID must be positive, got {pid}")
    return pid


def format_memory(kb: int | None) -> str:
    if kb is None:
        return "-"
    if kb >= 1024 * 1024:
        return f"{kb / 1024 / 1024:.1f} GiB"
    if kb >= 1024:
        return f"{kb / 1024:.1f} MiB"
    return f"{kb} KiB"


def render_table(entries: list[PortEntry]) -> str:
    if not entries:
        return "No listening ports found."
    rows = [
        (
            e.protocol.upper(),
            e.local_address,
            str(e.local_port),
            e.state or "-",
            str(e.pid) if e.pid is not None else "-",
            e.process or "-",
            format_memory(e.memory_kb),
        )
        for e in entries
    ]
    header = ("PROTO", "ADDRESS", "PORT", "STATE", "PID", "PROCESS", "MEMORY")
    widths = [
        max(len(header[i]), *(len(r[i]) for r in rows)) for i in range(len(header))
    ]

    def fmt(row: tuple[str, ...]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip()

    return "\n".join([fmt(header), *(fmt(r) for r in rows)])


def _load_entries(args: argparse.Namespace) -> list[PortEntry]:
    if getattr(args, "input", None):
        if args.input == "-":
            text = sys.stdin.read()
        else:
            with open(args.input, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        return dedupe(filter_listening(parse_auto(text, args.format)))
    return collect()


def _emit(entries: list[PortEntry], as_json: bool) -> None:
    if as_json:
        print(json.dumps([e.to_dict() for e in entries], indent=2))
    else:
        print(render_table(entries))


def cmd_list(args: argparse.Namespace) -> int:
    entries = _load_entries(args)
    if args.port is not None:
        entries = [e for e in entries if e.local_port == args.port]
    if args.protocol:
        entries = [e for e in entries if e.protocol == args.protocol]
    if not args.input:  # memory only makes sense for live processes
        enrich_memory(entries)
    entries = sort_entries(entries, args.sort)
    _emit(entries, args.json)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    entries = [e for e in _load_entries(args) if e.local_port == args.port]
    if not args.input:
        enrich_memory(entries)
    entries = sort_entries(entries, "port")
    if not entries:
        if args.json:
            print("[]")
        else:
            print(f"Port {args.port} is free (nothing listening).")
        return 1
    _emit(entries, args.json)
    return 0


def cmd_kill(args: argparse.Namespace) -> int:
    if args.port is not None and args.pid is not None:
        print(
            "Give either a port or --pid, not both.",
            file=sys.stderr,
        )
        return 2
    if args.input and args.pid is not None:
        print(
            "--input cannot be combined with --pid: a saved snapshot "
            "says nothing about a PID on this machine.",
            file=sys.stderr,
        )
        return 2
    if args.input and args.yes:
        # A saved snapshot may describe another machine; its PIDs are
        # meaningless (and dangerous) here.
        print(
            "Refusing --yes with --input: PIDs in a saved snapshot do not "
            "belong to this machine. Drop --input to kill for real.",
            file=sys.stderr,
        )
        return 2
    if args.pid is not None:
        pids = [args.pid]
        label = f"PID {args.pid}"
    else:
        entries = [e for e in _load_entries(args) if e.local_port == args.port]
        pids = sorted({e.pid for e in entries if e.pid is not None})
        label = f"port {args.port}"
        if entries and not pids:
            print(
                f"Port {args.port} is in use but the owning PID is unknown "
                "(try running with sudo / as Administrator).",
                file=sys.stderr,
            )
            return 1
        if not pids:
            print(f"Nothing is listening on port {args.port}.", file=sys.stderr)
            return 1
        if not args.input:
            enrich_memory(entries)
        print(render_table(sort_entries(entries, "port")))

    # Refuse protected PIDs even in a dry run, so the preview never
    # promises a kill that --yes would then refuse.
    refused = []
    for pid in pids:
        try:
            check_killable(pid)
        except KillRefused as exc:
            refused.append(str(exc))
    if refused:
        for message in refused:
            print(message, file=sys.stderr)
        return 1

    if not args.yes:
        print(
            f"\nDry run: would terminate PID(s) {', '.join(map(str, pids))} "
            f"({label}). Re-run with --yes to actually do it."
        )
        return 0

    failed = False
    for pid in pids:
        try:
            terminate(pid, force=args.force)
            print(f"Terminated PID {pid}.")
        except (KillRefused, OSError, subprocess.SubprocessError) as exc:
            print(f"Could not terminate PID {pid}: {exc}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portguard",
        description="List listening ports and the processes behind them; "
        "check or free a port.",
    )
    parser.add_argument("--version", action="version", version=f"portguard {__version__}")
    sub = parser.add_subparsers(dest="command")

    def add_input(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--input",
            metavar="FILE",
            help="parse saved netstat/ss/lsof output from FILE ('-' = stdin) "
            "instead of the live system",
        )
        p.add_argument(
            "--format",
            choices=["auto", "netstat", "ss", "lsof"],
            default="auto",
            help="format of --input (default: auto-detect)",
        )

    p_list = sub.add_parser("list", help="list listening ports (default)")
    p_list.add_argument("--port", type=_port, help="only this port")
    p_list.add_argument("--protocol", choices=["tcp", "udp"])
    p_list.add_argument(
        "--sort",
        choices=["port", "memory", "pid", "process"],
        default="port",
        help="sort order (memory = biggest first)",
    )
    p_list.add_argument("--json", action="store_true")
    add_input(p_list)
    p_list.set_defaults(func=cmd_list)

    p_check = sub.add_parser("check", help="who is using this port?")
    p_check.add_argument("port", type=_port)
    p_check.add_argument("--json", action="store_true")
    add_input(p_check)
    p_check.set_defaults(func=cmd_check)

    p_kill = sub.add_parser(
        "kill", help="terminate the process on a port (dry-run unless --yes)"
    )
    p_kill.add_argument("port", type=_port, nargs="?", help="port to free")
    p_kill.add_argument("--pid", type=_pid, help="terminate this PID directly")
    p_kill.add_argument(
        "--yes", action="store_true", help="actually terminate (default: dry run)"
    )
    p_kill.add_argument(
        "--force", action="store_true", help="force kill (SIGKILL / taskkill /F)"
    )
    add_input(p_kill)
    p_kill.set_defaults(func=cmd_kill)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        argv = ["list"]  # bare `portguard` == `portguard list`
    args = parser.parse_args(argv)
    if getattr(args, "command", None) == "kill" and args.port is None and args.pid is None:
        parser.error("kill needs a port or --pid")
    try:
        return args.func(args)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"portguard: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
