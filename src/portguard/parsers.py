"""Pure parsers for netstat / ss / lsof output.

Every function here takes plain text and returns ``PortEntry`` objects.
No subprocess, no I/O -- so the parsing logic is fully unit-testable with
sample output captured from Windows, Linux and macOS.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class PortEntry:
    """One listening (or bound) socket."""

    protocol: str  # "tcp" or "udp" (lowercase)
    local_address: str  # e.g. "0.0.0.0", "127.0.0.1", "::", "*"
    local_port: int
    state: str = ""  # e.g. "LISTEN", "LISTENING", "UNCONN", "" for UDP
    pid: int | None = None
    process: str = ""  # process name when the source provides it
    memory_kb: int | None = None  # filled in later by system.enrich_memory

    def to_dict(self) -> dict:
        return {
            "protocol": self.protocol,
            "local_address": self.local_address,
            "local_port": self.local_port,
            "state": self.state,
            "pid": self.pid,
            "process": self.process,
            "memory_kb": self.memory_kb,
        }


def _split_host_port(token: str) -> tuple[str, int] | None:
    """Split ``host:port`` / ``[::1]:8080`` / ``:::22`` / ``*:53``.

    Returns ``(host, port)`` or ``None`` when the token has no numeric port.
    """
    token = token.strip()
    if not token:
        return None
    if token.startswith("["):
        end = token.find("]")
        if end == -1 or end + 1 >= len(token) or token[end + 1] != ":":
            return None
        host, port_s = token[1:end], token[end + 2 :]
    elif ":" in token:
        host, _, port_s = token.rpartition(":")
        host = host or "*"
    else:
        return None
    if not port_s.isdigit():
        return None
    port = int(port_s)
    if not 0 <= port <= 65535:
        return None
    return host, port


# --------------------------------------------------------------------------
# netstat
# --------------------------------------------------------------------------
# Windows (netstat -ano):
#   TCP    0.0.0.0:135    0.0.0.0:0     LISTENING   1234
#   TCP    [::]:445       [::]:0        LISTENING   4
#   UDP    0.0.0.0:500    *:*                       1234
# Linux (netstat -tulnp):
#   tcp    0  0  0.0.0.0:22    0.0.0.0:*   LISTEN   1234/sshd
#   tcp6   0  0  :::80         :::*        LISTEN   5678/nginx
#   udp    0  0  0.0.0.0:53    0.0.0.0:*            999/named
# macOS (netstat -an -p tcp) has no PID column; those lines are skipped
# for process info but still parsed when the shape matches.

_WIN_RE = re.compile(
    r"^\s*(TCP|UDP)\s+(\S+)\s+(\S+)(?:\s+(\S+))?\s+(\d+)\s*$", re.IGNORECASE
)
_LINUX_RE = re.compile(
    r"^\s*(tcp6?|udp6?)\s+\d+\s+\d+\s+(\S+)\s+(\S+)(?:\s+(\S+))?(?:\s+(\S+))?\s*$",
    re.IGNORECASE,
)


def parse_netstat(text: str) -> list[PortEntry]:
    """Parse Windows ``netstat -ano`` or Linux ``netstat -tulnp`` output."""
    entries: list[PortEntry] = []
    for line in text.splitlines():
        entry = _parse_netstat_line(line)
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_netstat_line(line: str) -> PortEntry | None:
    m = _WIN_RE.match(line)
    if m:
        proto, local, _foreign, state_or_pid, pid_s = m.groups()
        # UDP lines on Windows have no state column, so the regex above
        # still lines up: state group is None only when there are 4 fields,
        # but the pattern requires 5 -- handle the 4-field shape below.
        hp = _split_host_port(local)
        if hp is None:
            return None
        host, port = hp
        return PortEntry(
            protocol=proto.lower(),
            local_address=host,
            local_port=port,
            state=(state_or_pid or "").upper(),
            pid=int(pid_s),
        )

    # Windows UDP: "UDP  0.0.0.0:500  *:*  1234" (no state)
    parts = line.split()
    if (
        len(parts) == 4
        and parts[0].upper() in ("TCP", "UDP")
        and parts[3].isdigit()
    ):
        hp = _split_host_port(parts[1])
        if hp is None:
            return None
        host, port = hp
        return PortEntry(
            protocol=parts[0].lower(),
            local_address=host,
            local_port=port,
            state="",
            pid=int(parts[3]),
        )

    m = _LINUX_RE.match(line)
    if m:
        proto, local, _foreign, state, pid_prog = m.groups()
        hp = _split_host_port(local)
        if hp is None:
            return None
        host, port = hp
        pid: int | None = None
        process = ""
        # The last column is "1234/sshd", "-" or absent. For UDP there is
        # no state column, so "999/named" lands in the state group.
        if state == "-":
            # UDP has no state column, so a bare "-" (PID unknown, e.g.
            # without sudo) lands in the state group.  It is not a state:
            # leaving it there would make filter_listening drop the row.
            state = ""
        for candidate in (pid_prog, state):
            if candidate and "/" in candidate:
                pid_part, _, prog = candidate.partition("/")
                if pid_part.isdigit():
                    pid, process = int(pid_part), prog
                    if candidate is state:
                        state = ""
                    break
        return PortEntry(
            protocol=proto.lower().rstrip("6"),
            local_address=host,
            local_port=port,
            state=(state or "").upper(),
            pid=pid,
            process=process,
        )
    return None


# --------------------------------------------------------------------------
# ss (Linux, iproute2)
# --------------------------------------------------------------------------
#   tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1234,fd=3))
#   tcp LISTEN 0 4096 [::]:80 [::]:* users:(("nginx",pid=5678,fd=6),("nginx",pid=5679,fd=6))
#   udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("named",pid=999,fd=512))
# Without -p the users:(...) part is absent.

# users:(("nginx",pid=100,fd=6),("nginx",pid=101,fd=6)) -- one tuple per process
_SS_USER_RE = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')


def parse_ss(text: str) -> list[PortEntry]:
    """Parse ``ss -tulnp`` output. One entry per (socket, process) pair."""
    entries: list[PortEntry] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].lower() not in ("tcp", "udp"):
            continue
        proto, state = parts[0].lower(), parts[1].upper()
        # Columns: Netid State Recv-Q Send-Q Local Peer [Process]
        hp = _split_host_port(parts[4])
        if hp is None:
            continue
        host, port = hp
        users = _SS_USER_RE.findall(line)
        if not users:
            entries.append(
                PortEntry(proto, host, port, state=state)
            )
        for name, pid_s in users:
            entries.append(
                PortEntry(
                    proto, host, port, state=state, pid=int(pid_s), process=name
                )
            )
    return entries


# --------------------------------------------------------------------------
# lsof (macOS / Linux)
# --------------------------------------------------------------------------
#   COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
#   sshd    1234 root   3u  IPv4  12345      0t0  TCP *:22 (LISTEN)
#   python3 5678 alice  5u  IPv6  67890      0t0  TCP [::1]:8000 (LISTEN)
#   named    999 root 512u  IPv4  11111      0t0  UDP *:53

_LSOF_RE = re.compile(
    r"^(\S+)\s+(\d+)\s+\S+\s+\S+\s+IPv[46]\s+\S+\s+\S+\s+(TCP|UDP)\s+(\S+)"
    r"(?:\s+\(([^)]+)\))?\s*$",
    re.IGNORECASE,
)


def parse_lsof(text: str) -> list[PortEntry]:
    """Parse ``lsof -nP -i`` output (listening TCP / bound UDP)."""
    entries: list[PortEntry] = []
    for line in text.splitlines():
        m = _LSOF_RE.match(line.strip())
        if not m:
            continue
        command, pid_s, proto, name, state = m.groups()
        # NAME may be "127.0.0.1:8000->10.0.0.1:443" for connections;
        # keep only the local side.
        local = name.split("->", 1)[0]
        hp = _split_host_port(local)
        if hp is None:
            continue
        host, port = hp
        entries.append(
            PortEntry(
                protocol=proto.lower(),
                local_address=host,
                local_port=port,
                state=(state or "").upper(),
                pid=int(pid_s),
                process=command,
            )
        )
    return entries


# --------------------------------------------------------------------------
# Auto-detection
# --------------------------------------------------------------------------

def detect_format(text: str) -> str:
    """Guess which tool produced ``text``: "netstat", "ss" or "lsof"."""
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if low.startswith("command") and "pid" in low and "name" in low:
            return "lsof"
        if low.startswith("netid") or "users:((" in low:
            return "ss"
        if "proto" in low and "local address" in low:
            return "netstat"
        if re.match(r"^(tcp|udp)\s+(listen|unconn|estab)\b", low):
            return "ss"
        if re.match(r"^(tcp6?|udp6?)\s+\d+\s+\d+\s", low):
            return "netstat"
        if re.match(r"^(tcp|udp)\s+\S+:\d+\s", low):
            return "netstat"
        if _LSOF_RE.match(s):
            return "lsof"
    return "netstat"


_PARSERS = {"netstat": parse_netstat, "ss": parse_ss, "lsof": parse_lsof}


def parse_auto(text: str, fmt: str = "auto") -> list[PortEntry]:
    """Parse ``text`` with the named format, or auto-detect when "auto"."""
    if fmt == "auto":
        fmt = detect_format(text)
    parser = _PARSERS.get(fmt)
    if parser is None:
        raise ValueError(f"unknown format: {fmt!r} (use auto/netstat/ss/lsof)")
    return parser(text)


def filter_listening(entries: list[PortEntry]) -> list[PortEntry]:
    """Keep listening TCP sockets and bound UDP sockets.

    UDP has no LISTEN state, so an empty/UNCONN state counts as bound.
    """
    keep = []
    for e in entries:
        if e.protocol == "tcp":
            if e.state in ("LISTEN", "LISTENING"):
                keep.append(e)
        else:
            if e.state in ("", "-", "UNCONN", "LISTEN", "LISTENING"):
                keep.append(e)
    return keep


def dedupe(entries: list[PortEntry]) -> list[PortEntry]:
    """Drop exact duplicates (same proto/address/port/pid/process)."""
    seen: set[tuple] = set()
    out: list[PortEntry] = []
    for e in entries:
        key = (e.protocol, e.local_address, e.local_port, e.pid, e.process)
        if key not in seen:
            seen.add(key)
            out.append(e)
    return out
