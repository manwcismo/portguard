import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from portguard.cli import format_memory, main, render_table  # noqa: E402
from portguard.parsers import PortEntry  # noqa: E402

SS_SAMPLE = """\
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      511    127.0.0.1:8000      0.0.0.0:*    users:(("python3",pid=5678,fd=5))
tcp   LISTEN 0      4096   0.0.0.0:22          0.0.0.0:*    users:(("sshd",pid=1234,fd=3))
udp   UNCONN 0      0      0.0.0.0:53          0.0.0.0:*    users:(("named",pid=999,fd=512))
"""


class CliTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        tmp.write(SS_SAMPLE)
        tmp.close()
        self.input = tmp.name
        self.addCleanup(Path(self.input).unlink, missing_ok=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()


class TestListAndCheck(CliTestCase):
    def test_list_table_sorted_by_port(self):
        code, out, _ = self.run_cli(["list", "--input", self.input])
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertIn("PROTO", lines[0])
        self.assertLess(out.index("sshd"), out.index("python3"))  # 22 before 8000

    def test_list_json_and_protocol_filter(self):
        code, out, _ = self.run_cli(
            ["list", "--input", self.input, "--protocol", "udp", "--json"]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual([(d["local_port"], d["process"]) for d in data], [(53, "named")])

    def test_list_port_filter(self):
        code, out, _ = self.run_cli(["list", "--input", self.input, "--port", "8000"])
        self.assertEqual(code, 0)
        self.assertIn("python3", out)
        self.assertNotIn("sshd", out)

    def test_check_found_and_free(self):
        code, out, _ = self.run_cli(["check", "8000", "--input", self.input])
        self.assertEqual(code, 0)
        self.assertIn("5678", out)

        code, out, _ = self.run_cli(["check", "12345", "--input", self.input])
        self.assertEqual(code, 1)
        self.assertIn("free", out)

    def test_check_json_free_is_empty_list(self):
        code, out, _ = self.run_cli(
            ["check", "12345", "--input", self.input, "--json"]
        )
        self.assertEqual((code, json.loads(out)), (1, []))


class TestKill(CliTestCase):
    def test_kill_without_yes_is_dry_run(self):
        with patch("portguard.cli.terminate") as terminate:
            code, out, _ = self.run_cli(["kill", "8000", "--input", self.input])
        self.assertEqual(code, 0)
        terminate.assert_not_called()
        self.assertIn("Dry run", out)
        self.assertIn("5678", out)
        self.assertIn("--yes", out)

    def test_kill_free_port(self):
        code, _, err = self.run_cli(["kill", "12345", "--input", self.input])
        self.assertEqual(code, 1)
        self.assertIn("Nothing is listening", err)

    def test_kill_yes_with_input_refused(self):
        with patch("portguard.cli.terminate") as terminate:
            code, _, err = self.run_cli(
                ["kill", "8000", "--input", self.input, "--yes"]
            )
        self.assertEqual(code, 2)
        terminate.assert_not_called()
        self.assertIn("Refusing", err)

    def test_kill_by_pid_with_yes(self):
        with patch("portguard.cli.terminate") as terminate:
            code, out, _ = self.run_cli(["kill", "--pid", "4242", "--yes"])
        self.assertEqual(code, 0)
        terminate.assert_called_once_with(4242, force=False)
        self.assertIn("Terminated PID 4242", out)

    def test_kill_by_pid_dry_run(self):
        with patch("portguard.cli.terminate") as terminate:
            code, out, _ = self.run_cli(["kill", "--pid", "4242"])
        self.assertEqual(code, 0)
        terminate.assert_not_called()
        self.assertIn("Dry run", out)

    def test_kill_live_port_with_yes(self):
        entries = [PortEntry("tcp", "127.0.0.1", 8000, "LISTEN", 5678, "python3")]
        with patch("portguard.cli.collect", return_value=entries), patch(
            "portguard.cli.enrich_memory", side_effect=lambda e: e
        ), patch("portguard.cli.terminate") as terminate:
            code, out, _ = self.run_cli(["kill", "8000", "--yes", "--force"])
        self.assertEqual(code, 0)
        terminate.assert_called_once_with(5678, force=True)
        self.assertIn("Terminated PID 5678", out)


class TestValidation(CliTestCase):
    def test_invalid_ports_are_usage_errors(self):
        # argparse exits with code 2 on a bad type value.
        for argv in (["check", "0"], ["check", "65536"], ["check", "-1"],
                     ["kill", "99999"], ["list", "--port", "0"]):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as ctx:
                    self.run_cli(argv)
                self.assertEqual(ctx.exception.code, 2)

    def test_kill_port_and_pid_together_refused(self):
        with patch("portguard.cli.terminate") as terminate:
            code, _, err = self.run_cli(["kill", "8000", "--pid", "4242"])
        self.assertEqual(code, 2)
        terminate.assert_not_called()
        self.assertIn("not both", err)

    def test_kill_pid_with_input_refused(self):
        code, _, err = self.run_cli(
            ["kill", "--pid", "4242", "--input", self.input]
        )
        self.assertEqual(code, 2)
        self.assertIn("--input", err)

    def test_kill_protected_pid_refused_even_in_dry_run(self):
        with patch("portguard.cli.terminate") as terminate:
            code, out, err = self.run_cli(["kill", "--pid", "1"])
        self.assertEqual(code, 1)
        terminate.assert_not_called()
        self.assertNotIn("Dry run", out)
        self.assertIn("refusing", err)


class TestMainEntry(unittest.TestCase):
    """main() with no argv must read sys.argv (console-script / -m path)."""

    def test_main_reads_sys_argv(self):
        entries = [PortEntry("tcp", "127.0.0.1", 8000, "LISTEN", 5678, "python3")]
        out = io.StringIO()
        with patch.object(sys, "argv", ["portguard", "check", "8000"]), patch(
            "portguard.cli.collect", return_value=entries
        ), patch("portguard.cli.enrich_memory", side_effect=lambda e: e), redirect_stdout(out):
            code = main()
        self.assertEqual(code, 0)
        self.assertIn("python3", out.getvalue())

    def test_bare_main_defaults_to_list(self):
        out = io.StringIO()
        with patch.object(sys, "argv", ["portguard"]), patch(
            "portguard.cli.collect", return_value=[]
        ), patch("portguard.cli.enrich_memory", side_effect=lambda e: e), redirect_stdout(out):
            code = main()
        self.assertEqual(code, 0)
        self.assertIn("No listening ports", out.getvalue())


class TestFormatting(unittest.TestCase):
    def test_format_memory(self):
        self.assertEqual(format_memory(None), "-")
        self.assertEqual(format_memory(512), "512 KiB")
        self.assertEqual(format_memory(2048), "2.0 MiB")
        self.assertEqual(format_memory(2 * 1024 * 1024), "2.0 GiB")

    def test_render_empty(self):
        self.assertEqual(render_table([]), "No listening ports found.")


if __name__ == "__main__":
    unittest.main()
