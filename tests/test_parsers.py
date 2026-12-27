import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from portguard.parsers import (  # noqa: E402
    dedupe,
    detect_format,
    filter_listening,
    parse_auto,
    parse_lsof,
    parse_netstat,
    parse_ss,
)

WINDOWS_NETSTAT = """\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1234
  TCP    127.0.0.1:8000         0.0.0.0:0              LISTENING       5678
  TCP    192.168.1.5:52341      93.184.216.34:443      ESTABLISHED     5678
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    [::1]:8080             [::]:0                 LISTENING       9999
  UDP    0.0.0.0:500            *:*                                    1234
  UDP    [::]:5353              *:*                                    2222
"""

LINUX_NETSTAT = """\
Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1234/sshd
tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      2345/mysqld
tcp6       0      0 :::80                   :::*                    LISTEN      5678/nginx
tcp6       0      0 ::1:631                 :::*                    LISTEN      -
udp        0      0 0.0.0.0:53              0.0.0.0:*                           999/named
udp6       0      0 :::123                  :::*                                888/ntpd
"""

SS_OUTPUT = """\
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      4096   0.0.0.0:22          0.0.0.0:*    users:(("sshd",pid=1234,fd=3))
tcp   LISTEN 0      511    127.0.0.1:8000      0.0.0.0:*    users:(("python3",pid=5678,fd=5))
tcp   LISTEN 0      511    [::]:80             [::]:*       users:(("nginx",pid=100,fd=6),("nginx",pid=101,fd=6))
udp   UNCONN 0      0      0.0.0.0:53          0.0.0.0:*    users:(("named",pid=999,fd=512))
tcp   LISTEN 0      4096   *:9000              *:*          users:(("node",pid=777,fd=20))
"""

SS_NO_PROCESS = """\
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port
tcp   LISTEN 0      4096   0.0.0.0:22          0.0.0.0:*
udp   UNCONN 0      0      127.0.0.53%lo:53    0.0.0.0:*
"""

LSOF_OUTPUT = """\
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
sshd     1234 root    3u  IPv4  12345      0t0  TCP *:22 (LISTEN)
python3  5678 alice   5u  IPv4  67890      0t0  TCP 127.0.0.1:8000 (LISTEN)
node      777 alice  20u  IPv6  11111      0t0  TCP [::1]:3000 (LISTEN)
named     999 root  512u  IPv4  22222      0t0  UDP *:53
"""


class TestWindowsNetstat(unittest.TestCase):
    def setUp(self):
        self.entries = parse_netstat(WINDOWS_NETSTAT)

    def test_parses_all_rows(self):
        self.assertEqual(len(self.entries), 7)

    def test_tcp_listening_fields(self):
        e = self.entries[0]
        self.assertEqual(
            (e.protocol, e.local_address, e.local_port, e.state, e.pid),
            ("tcp", "0.0.0.0", 135, "LISTENING", 1234),
        )

    def test_ipv6_brackets_stripped(self):
        by_port = {e.local_port: e for e in self.entries}
        self.assertEqual(by_port[445].local_address, "::")
        self.assertEqual(by_port[8080].local_address, "::1")

    def test_udp_has_no_state_but_has_pid(self):
        udp = [e for e in self.entries if e.protocol == "udp"]
        self.assertEqual([(e.local_port, e.pid) for e in udp], [(500, 1234), (5353, 2222)])
        self.assertTrue(all(e.state == "" for e in udp))

    def test_filter_listening_drops_established(self):
        kept = filter_listening(self.entries)
        self.assertEqual(len(kept), 6)
        self.assertNotIn(52341, [e.local_port for e in kept])


class TestLinuxNetstat(unittest.TestCase):
    def setUp(self):
        self.entries = parse_netstat(LINUX_NETSTAT)

    def test_parses_all_rows(self):
        self.assertEqual(len(self.entries), 6)

    def test_pid_and_program_split(self):
        e = self.entries[0]
        self.assertEqual((e.pid, e.process), (1234, "sshd"))

    def test_tcp6_normalised_and_wildcard(self):
        e = [x for x in self.entries if x.local_port == 80][0]
        self.assertEqual((e.protocol, e.local_address, e.process), ("tcp", "::", "nginx"))

    def test_dash_pid_means_unknown(self):
        e = [x for x in self.entries if x.local_port == 631][0]
        self.assertIsNone(e.pid)
        self.assertEqual(e.local_address, "::1")

    def test_udp_dash_pid_is_kept_as_listening(self):
        # Without sudo, netstat shows "-" instead of PID/program; for UDP
        # (no state column) that dash must not become a bogus state that
        # filter_listening then drops.
        entries = parse_netstat(
            "udp        0      0 0.0.0.0:53            0.0.0.0:*"
            "                           -\n"
            "udp6       0      0 :::123                :::*"
            "                                -\n"
        )
        self.assertEqual(
            [(e.local_port, e.state, e.pid) for e in entries],
            [(53, "", None), (123, "", None)],
        )
        self.assertEqual(len(filter_listening(entries)), 2)

    def test_udp_program_without_state(self):
        e = [x for x in self.entries if x.local_port == 53][0]
        self.assertEqual((e.protocol, e.state, e.pid, e.process), ("udp", "", 999, "named"))


class TestSs(unittest.TestCase):
    def test_parses_users(self):
        entries = parse_ss(SS_OUTPUT)
        self.assertEqual(len(entries), 6)  # nginx row expands to two PIDs
        sshd = entries[0]
        self.assertEqual(
            (sshd.protocol, sshd.local_port, sshd.state, sshd.pid, sshd.process),
            ("tcp", 22, "LISTEN", 1234, "sshd"),
        )

    def test_multi_process_row(self):
        pids = sorted(e.pid for e in parse_ss(SS_OUTPUT) if e.local_port == 80)
        self.assertEqual(pids, [100, 101])

    def test_wildcard_and_udp(self):
        entries = parse_ss(SS_OUTPUT)
        node = [e for e in entries if e.process == "node"][0]
        self.assertEqual((node.local_address, node.local_port), ("*", 9000))
        udp = [e for e in entries if e.protocol == "udp"][0]
        self.assertEqual((udp.state, udp.process), ("UNCONN", "named"))
        self.assertIn(udp, filter_listening(entries))

    def test_without_process_column(self):
        entries = parse_ss(SS_NO_PROCESS)
        self.assertEqual(len(entries), 2)
        self.assertTrue(all(e.pid is None for e in entries))
        self.assertEqual(entries[1].local_address, "127.0.0.53%lo")


class TestLsof(unittest.TestCase):
    def setUp(self):
        self.entries = parse_lsof(LSOF_OUTPUT)

    def test_parses_all_rows(self):
        self.assertEqual(len(self.entries), 4)

    def test_fields(self):
        e = self.entries[1]
        self.assertEqual(
            (e.process, e.pid, e.protocol, e.local_address, e.local_port, e.state),
            ("python3", 5678, "tcp", "127.0.0.1", 8000, "LISTEN"),
        )

    def test_ipv6_and_udp(self):
        by_port = {e.local_port: e for e in self.entries}
        self.assertEqual(by_port[3000].local_address, "::1")
        self.assertEqual((by_port[53].protocol, by_port[53].state), ("udp", ""))


class TestAutoAndHelpers(unittest.TestCase):
    def test_detect_format(self):
        self.assertEqual(detect_format(WINDOWS_NETSTAT), "netstat")
        self.assertEqual(detect_format(LINUX_NETSTAT), "netstat")
        self.assertEqual(detect_format(SS_OUTPUT), "ss")
        self.assertEqual(detect_format(SS_NO_PROCESS), "ss")
        self.assertEqual(detect_format(LSOF_OUTPUT), "lsof")

    def test_parse_auto_matches_explicit(self):
        self.assertEqual(len(parse_auto(SS_OUTPUT)), len(parse_ss(SS_OUTPUT)))
        self.assertEqual(len(parse_auto(LSOF_OUTPUT, "lsof")), 4)

    def test_parse_auto_rejects_unknown_format(self):
        with self.assertRaises(ValueError):
            parse_auto("whatever", "bogus")

    def test_garbage_yields_nothing(self):
        self.assertEqual(parse_auto("hello\nworld\n"), [])
        self.assertEqual(parse_netstat(""), [])

    def test_dedupe(self):
        entries = parse_ss(SS_OUTPUT)
        self.assertEqual(len(dedupe(entries + entries)), len(entries))

    def test_to_dict(self):
        d = parse_ss(SS_OUTPUT)[0].to_dict()
        self.assertEqual(d["local_port"], 22)
        self.assertEqual(d["process"], "sshd")
        self.assertIsNone(d["memory_kb"])


if __name__ == "__main__":
    unittest.main()
