import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from portguard.parsers import PortEntry  # noqa: E402
from portguard.system import (  # noqa: E402
    KillRefused,
    check_killable,
    collect,
    collect_commands,
    enrich_memory,
    parse_proc_status,
    parse_ps_rss,
    parse_tasklist_csv,
    sort_entries,
    terminate,
)

SS_SAMPLE = (
    'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1234,fd=3))\n'
    'tcp LISTEN 0 511 127.0.0.1:8000 0.0.0.0:* users:(("python3",pid=5678,fd=5))\n'
)


class TestCollect(unittest.TestCase):
    def test_linux_uses_ss(self):
        seen = []

        def runner(cmd):
            seen.append(cmd)
            return SS_SAMPLE

        entries = collect(runner=runner, system="Linux")
        self.assertEqual(seen, [["ss", "-tulnp"]])
        self.assertEqual([e.local_port for e in entries], [22, 8000])

    def test_linux_falls_back_to_netstat(self):
        def runner(cmd):
            if cmd[0] == "ss":
                raise OSError("ss: not found")
            return "tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 1234/sshd\n"

        entries = collect(runner=runner, system="Linux")
        self.assertEqual([(e.local_port, e.process) for e in entries], [(22, "sshd")])

    def test_windows_command(self):
        self.assertEqual(
            collect_commands("Windows"), [(["netstat", "-ano"], "netstat")]
        )

    def test_macos_commands(self):
        cmds = collect_commands("Darwin")
        self.assertEqual([c[0][0] for c in cmds], ["lsof", "lsof"])

    def test_linux_ss_success_with_no_ports_is_empty_not_error(self):
        # ss ran fine and found nothing listening: that is a valid empty
        # result, even if netstat is not installed as a fallback.
        def runner(cmd):
            if cmd[0] == "ss":
                return "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            raise OSError("netstat: not found")

        self.assertEqual(collect(runner=runner, system="Linux"), [])

    def test_macos_partial_failure_still_returns_what_worked(self):
        def runner(cmd):
            if "-iTCP" in cmd:
                return (
                    "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
                    "sshd 1234 root 3u IPv4 1 0t0 TCP *:22 (LISTEN)\n"
                )
            raise OSError("lsof udp failed")

        entries = collect(runner=runner, system="Darwin")
        self.assertEqual([e.local_port for e in entries], [22])

    def test_collect_raises_when_nothing_works(self):
        def runner(cmd):
            raise OSError("nope")

        with self.assertRaises(OSError):
            collect(runner=runner, system="Linux")


class TestMemoryParsers(unittest.TestCase):
    def test_ps_rss(self):
        self.assertEqual(parse_ps_rss("  45678\n"), 45678)
        self.assertIsNone(parse_ps_rss(""))
        self.assertIsNone(parse_ps_rss("abc"))

    def test_tasklist_csv(self):
        out = '"python.exe","5678","Console","1","45,678 K"\n'
        self.assertEqual(parse_tasklist_csv(out), 45678)
        self.assertIsNone(parse_tasklist_csv("INFO: No tasks are running"))

    def test_proc_status(self):
        text = "Name:\tpython3\nVmPeak:\t 100000 kB\nVmRSS:\t   45678 kB\n"
        self.assertEqual(parse_proc_status(text), 45678)
        self.assertIsNone(parse_proc_status("Name:\tkthread\n"))


class TestSortAndEnrich(unittest.TestCase):
    def entries(self):
        return [
            PortEntry("tcp", "0.0.0.0", 8000, "LISTEN", 30, "small", 1000),
            PortEntry("tcp", "0.0.0.0", 22, "LISTEN", 10, "big", 90000),
            PortEntry("tcp", "0.0.0.0", 80, "LISTEN", 20, "unknown", None),
        ]

    def test_sort_by_memory_desc_unknown_last(self):
        ordered = sort_entries(self.entries(), "memory")
        self.assertEqual([e.process for e in ordered], ["big", "small", "unknown"])

    def test_sort_by_port_pid_process(self):
        self.assertEqual(
            [e.local_port for e in sort_entries(self.entries(), "port")],
            [22, 80, 8000],
        )
        self.assertEqual(
            [e.pid for e in sort_entries(self.entries(), "pid")], [10, 20, 30]
        )
        self.assertEqual(
            [e.process for e in sort_entries(self.entries(), "process")],
            ["big", "small", "unknown"],
        )

    def test_sort_rejects_unknown_key(self):
        with self.assertRaises(ValueError):
            sort_entries(self.entries(), "bogus")

    def test_enrich_memory_caches_per_pid(self):
        calls = []

        def runner(cmd):
            calls.append(cmd)
            return "2048\n"

        entries = [
            PortEntry("tcp", "*", 8000, "LISTEN", 42, "python3"),
            PortEntry("tcp", "*", 8001, "LISTEN", 42, "python3"),
            PortEntry("tcp", "*", 9000, "LISTEN", None, ""),
        ]
        enrich_memory(entries, runner=runner, system="Darwin")
        self.assertEqual(len(calls), 1)  # one ps call for the shared PID
        self.assertEqual([e.memory_kb for e in entries], [2048, 2048, None])


class TestTerminate(unittest.TestCase):
    def test_refuses_system_pids_and_self(self):
        for pid in (0, 1, os.getpid()):
            with self.assertRaises(KillRefused):
                check_killable(pid)

    def test_posix_sigterm_and_sigkill(self):
        import signal

        with patch("portguard.system.os.kill") as kill:
            terminate(4242, system="Linux")
            kill.assert_called_once_with(4242, signal.SIGTERM)
            terminate(4242, force=True, system="Darwin")
            kill.assert_called_with(4242, signal.SIGKILL)

    def test_windows_taskkill(self):
        seen = []
        terminate(4242, runner=lambda cmd: seen.append(cmd) or "", system="Windows")
        terminate(
            4242, force=True, runner=lambda cmd: seen.append(cmd) or "", system="Windows"
        )
        self.assertEqual(
            seen,
            [["taskkill", "/PID", "4242"], ["taskkill", "/PID", "4242", "/F"]],
        )


if __name__ == "__main__":
    unittest.main()
