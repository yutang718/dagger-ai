"""Read kernel-rejected connect attempts from a fixed, isolated test child."""
from __future__ import annotations

import ctypes
import errno
import json
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import unittest


# Linux ptrace UAPI. The fixture only reads syscall information and sockaddr bytes.
_TRACEME = 0
_PEEKDATA = 2
_SYSCALL = 24
_SETOPTIONS = 0x4200
_GET_SYSCALL_INFO = 0x420E
_TRACESYSGOOD = 1
_EXITKILL = 0x00100000
_ENTRY = 1
_EXIT = 2

_PEERS = ((socket.AF_INET, "192.0.2.10", 443), (socket.AF_INET6, "2001:db8::10", 8443))
_libc = ctypes.CDLL(None, use_errno=True)


def _ptrace(request, pid=0, address=0, data=0):
    call = _libc.ptrace
    call.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
    call.restype = ctypes.c_long
    ctypes.set_errno(0)
    value = call(request, pid, address, data)
    error = ctypes.get_errno()
    if value == -1 and error:
        raise OSError(error, os.strerror(error))
    return value


def _child():
    from isolation import deny_ip_egress

    deny_ip_egress()
    _ptrace(_TRACEME)
    os.kill(os.getpid(), signal.SIGSTOP)
    connect = _libc.connect
    connect.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint)
    connect.restype = ctypes.c_int
    # An AF_UNIX descriptor cannot carry either of the IP destinations. The
    # inherited guard rejects connect itself before dispatching to any socket.
    with socket.socket(socket.AF_UNIX) as inert:
        for family, ip, port in _PEERS:
            packed = socket.inet_pton(family, ip)
            sockaddr = struct.pack("=H", family) + struct.pack("!H", port)
            sockaddr += packed + bytes(8) if family == socket.AF_INET else bytes(4) + packed + bytes(4)
            ctypes.set_errno(0)
            result = connect(inert.fileno(), sockaddr, len(sockaddr))
            if result != -1 or ctypes.get_errno() != errno.EPERM:
                raise AssertionError("The kernel did not deny the connect syscall")


def _read_peer(pid, address, size):
    if not address or size not in (16, 28):
        return None
    word_size = ctypes.sizeof(ctypes.c_long)
    pieces = []
    for offset in range(0, size, word_size):
        read_at = min(offset, size - word_size)
        word = _ptrace(_PEEKDATA, pid, address + read_at)
        pieces.append(word.to_bytes(word_size, sys.byteorder, signed=True)[offset - read_at:])
    raw = b"".join(pieces)
    family = struct.unpack_from("=H", raw)[0]
    port = struct.unpack_from("!H", raw, 2)[0]
    if family == socket.AF_INET and size == 16:
        return socket.inet_ntop(family, raw[4:8]), port
    if family == socket.AF_INET6 and size == 28:
        return socket.inet_ntop(family, raw[8:24]), port
    return None


def _observe(pid):
    _, status = os.waitpid(pid, 0)
    if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGSTOP:
        raise AssertionError("The isolated trace child did not stop")
    _ptrace(_SETOPTIONS, pid, data=_TRACESYSGOOD | _EXITKILL)
    seccomp = ctypes.CDLL("libseccomp.so.2")
    seccomp.seccomp_syscall_resolve_name.argtypes = (ctypes.c_char_p,)
    seccomp.seccomp_syscall_resolve_name.restype = ctypes.c_int
    connect_number = seccomp.seccomp_syscall_resolve_name(b"connect")
    peer = None
    observations = []
    while True:
        _ptrace(_SYSCALL, pid)
        _, status = os.waitpid(pid, 0)
        if os.WIFEXITED(status):
            if os.WEXITSTATUS(status) != 0:
                raise AssertionError("The isolated trace child failed")
            return observations
        if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != (signal.SIGTRAP | 0x80):
            raise AssertionError("Unexpected state of the isolated trace child")
        info = ctypes.create_string_buffer(128)
        size = _ptrace(_GET_SYSCALL_INFO, pid, ctypes.sizeof(info), ctypes.byref(info))
        kind = info.raw[0]
        if kind == _ENTRY and size >= 56:
            number, _, address, length = struct.unpack_from("=4Q", info, 24)
            peer = _read_peer(pid, address, length) if number == connect_number else None
        elif kind == _EXIT and peer is not None and size >= 33:
            result = struct.unpack_from("=q", info, 24)[0]
            if result != -errno.EPERM:
                raise AssertionError("A traced connect was not denied")
            observations.append({"peer_ip": peer[0], "peer_port": peer[1], "pid": pid, "error": -result})
            peer = None


@unittest.skipUnless(sys.platform == "linux", "requires Linux ptrace and seccomp")
class RunnerConnectTraceTests(unittest.TestCase):
    def test_collect_denied_connects_from_isolated_child(self):
        # CI feeds this test through stdin inside the Runner fixture image.
        if not Path("/srv/isolation.py").is_file():
            self.skipTest("run using tests/runner-isolation-ci.sh")
        from egress_audit import EgressReplay

        pid = os.fork()
        if pid == 0:
            try:
                _child()
            except BaseException as error:
                os.write(2, (str(error) + "\n").encode())
                os._exit(1)
            os._exit(0)

        def timeout(_signum, _frame):
            raise TimeoutError("Isolated connect trace timed out")

        previous = signal.signal(signal.SIGALRM, timeout)
        signal.alarm(10)
        try:
            observations = _observe(pid)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
            try:
                still_running = os.waitpid(pid, os.WNOHANG) == (0, 0)
            except ChildProcessError:
                still_running = False
            if still_running:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)

        self.assertEqual([(item["peer_ip"], item["peer_port"]) for item in observations],
                         [(ip, port) for _, ip, port in _PEERS])
        replay = EgressReplay("https://fixture.invalid")
        with self.assertLogs("uvicorn.error", "INFO") as audit:
            job = replay.dns("https://fixture.invalid", ("93.184.216.34",))
            records = [replay.audit_blocked_test_connect(**item) for item in observations]
        self.assertEqual([json.loads(record.getMessage()) for record in audit.records], [job, *records])
        for record in records:
            self.assertEqual(record["job_id"], job["job_id"])
            self.assertEqual(record["pid"], pid)
            self.assertEqual(record["source"], "kernel_test")
            self.assertEqual(record["syscall_error"], "EPERM")
            self.assertEqual(record["outbound"], "blocked")
            self.assertEqual(record["decision"], "out_of_scope")
            self.assertEqual(record["decision_basis"], "peer_only")
        print("Kernel-denied IPv4 and IPv6 attempts were audited with PID, peer and job ID")


if __name__ == "__main__":
    unittest.main()
