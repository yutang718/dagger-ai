"""Offline regression tests for the Runner's network-denial boundary."""

from pathlib import Path
import subprocess
import sys
import unittest


@unittest.skipUnless(sys.platform == "linux", "requires Linux seccomp")
class RunnerEgressTests(unittest.TestCase):
    def test_denial_is_inherited_through_exec(self):
        repo_runner = Path(__file__).resolve().parents[1] / "tool_runner"
        runner_path = repo_runner if (repo_runner / "isolation.py").exists() else Path.cwd()
        verify = """
import errno
import socket

for family in (socket.AF_INET, socket.AF_INET6):
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        try:
            with socket.socket(family, kind):
                raise AssertionError("network socket was created")
        except PermissionError as error:
            assert error.errno == errno.EPERM
with socket.socket(socket.AF_UNIX):
    pass
left, right = socket.socketpair()
with left, right:
    left.sendall(b"ok")
    assert right.recv(2) == b"ok"
"""
        parent = (
            "import subprocess, sys\n"
            "from isolation import deny_ip_egress\n"
            "deny_ip_egress()\n"
            f"{verify}\n"
            f"subprocess.run([sys.executable, '-c', {verify!r}], check=True)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", parent], cwd=runner_path,
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
