"""Read kernel-rejected connect attempts from a fixed, isolated test child."""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
import errno
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import multiprocessing
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import unittest
from uuid import UUID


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
_OLD_ANSWER = "93.184.216.34"
_NEW_ANSWER = "93.184.216.35"
_ORIGIN = "https://fixture.invalid"
_DNS_QUESTION = b"\x07fixture\x07invalid\x00" + struct.pack("!HH", 1, 1)  # A, IN
_DNS_QUERY = struct.pack("!6H", 42, 0x0100, 1, 0, 0, 0) + _DNS_QUESTION
# One answer pointing back to the question name, with TTL zero and four IPv4 bytes.
_DNS_RESPONSE = (
    struct.pack("!6H", 42, 0x8180, 1, 1, 0, 0)
    + _DNS_QUESTION
    + struct.pack("!3HIH", 0xC00C, 1, 1, 0, 4)
)
_DNS_CHANGE_CHAIN = [
    ("dns", "matched_scope"),
    ("connect_attempt", "matched_scope"),
    ("dns", "matched_scope"),
    ("connect_attempt", "peer_mismatch"),
    ("connect_attempt", "matched_scope"),
    ("redirect", "origin_mismatch"),
    ("connect_attempt", "resolution_required"),
]
_libc = ctypes.CDLL(None, use_errno=True)


class _RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        port = self.server.server_port
        if self.path != "/start" or self.headers.get("Host") != f"fixture.invalid:{port}":
            self.send_error(404)
            return
        self.send_response(302)
        self.send_header("Location", f"http://other.invalid:{port}/next")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format, *args):
        pass


@contextmanager
def _loopback_services(answers=(_OLD_ANSWER, _OLD_ANSWER, _NEW_ANSWER)):
    # Only the test harness opens these loopback sockets. Trace children are
    # forked after the harness closes its copies of the listeners.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns, HTTPServer(
        ("127.0.0.1", 0), _RedirectHandler,
    ) as http:
        dns.bind(("127.0.0.1", 0))
        dns.settimeout(5)
        http.timeout = 5
        dns_address = dns.getsockname()
        http_port = http.server_port
        pid = os.fork()
        if pid == 0:
            try:
                for ip in answers:
                    query, client = dns.recvfrom(512)
                    if query != _DNS_QUERY:
                        raise AssertionError("Unexpected fixture DNS question")
                    dns.sendto(_DNS_RESPONSE + socket.inet_pton(socket.AF_INET, ip), client)
                http.handle_request()
            except BaseException as error:
                os.write(2, (str(error) + "\n").encode())
                os._exit(1)
            os._exit(0)

    try:
        yield dns_address, http_port
    finally:
        if os.waitpid(pid, os.WNOHANG) == (0, 0):
            os.kill(pid, signal.SIGTERM)
            os.waitpid(pid, 0)


def _resolve(dns_address):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.connect(dns_address)
        client.send(_DNS_QUERY)
        response = client.recv(512)
    if len(response) != len(_DNS_RESPONSE) + 4 or not response.startswith(_DNS_RESPONSE):
        raise AssertionError("Unexpected fixture DNS answer")
    return (socket.inet_ntop(socket.AF_INET, response[-4:]),)


def _redirect_location(http_port):
    connection = http.client.HTTPConnection("127.0.0.1", http_port, timeout=2)
    try:
        connection.request("GET", "/start", headers={"Host": f"fixture.invalid:{http_port}"})
        response = connection.getresponse()
        location = response.getheader("Location")
        if response.status != 302 or not location:
            raise AssertionError("Expected a fixture HTTP redirect")
        return location
    finally:
        connection.close()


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


def _child(peers):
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
        for family, ip, port in peers:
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


def _observe(pid, on_denied):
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
            observation = {"peer_ip": peer[0], "peer_port": peer[1], "pid": pid, "error": -result}
            observations.append(observation)
            on_denied(observation)
            peer = None


@unittest.skipUnless(sys.platform == "linux", "requires Linux ptrace and seccomp")
class RunnerConnectTraceTests(unittest.TestCase):
    def setUp(self):
        # CI feeds this test through stdin inside the Runner fixture image.
        if not Path("/srv/isolation.py").is_file():
            self.skipTest("run using tests/runner-isolation-ci.sh")

    def _capture(self, peers, on_denied):
        pid = os.fork()
        if pid == 0:
            try:
                _child(peers)
            except BaseException as error:
                os.write(2, (str(error) + "\n").encode())
                os._exit(1)
            os._exit(0)

        def timeout(_signum, _frame):
            raise TimeoutError("Isolated connect trace timed out")

        previous = signal.signal(signal.SIGALRM, timeout)
        signal.alarm(10)
        try:
            observations = _observe(pid, on_denied)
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
                         [(ip, port) for _, ip, port in peers])
        return pid

    def test_collect_denied_connects_from_isolated_child(self):
        from egress_audit import EgressReplay

        replay = EgressReplay(_ORIGIN)
        records = []
        with self.assertLogs("uvicorn.error", "INFO") as audit:
            pid = self._capture(_PEERS, lambda item: records.append(replay.audit_blocked_test_connect(**item)))
        self.assertEqual([json.loads(record.getMessage()) for record in audit.records], records)
        for record in records:
            self.assertEqual(record["job_id"], records[0]["job_id"])
            self.assertEqual(record["pid"], pid)
            self.assertEqual(record["source"], "kernel_test")
            self.assertEqual(record["syscall_error"], "EPERM")
            self.assertEqual(record["outbound"], "blocked")
            self.assertEqual(record["decision"], "out_of_scope")
            self.assertEqual(record["decision_basis"], "peer_only")
        print("Kernel-denied IPv4 and IPv6 attempts were audited with PID, peer and job ID")


    def test_dns_changes_and_cross_origin_redirect_only_affect_their_own_job(self):
        from egress_audit import EgressReplay

        first_connects = []
        second_connects = []

        def on_first_denial(observation):
            first_connects.append(first.audit_blocked_test_connect(**observation))
            # Consume fresh fixture responses while the tracee is stopped, before
            # the next actual connect attempt.
            if len(first_connects) == 1:
                first.dns(origin, _resolve(dns_address))
            elif len(first_connects) == 3:
                first.redirect(origin, _redirect_location(http_port))

        with _loopback_services() as (dns_address, http_port), self.assertLogs("uvicorn.error", "INFO") as audit:
            origin = f"http://fixture.invalid:{http_port}/start"
            first = EgressReplay(origin)
            second = EgressReplay(origin)
            old_peer = (socket.AF_INET, _OLD_ANSWER, http_port)
            new_peer = (socket.AF_INET, _NEW_ANSWER, http_port)
            first_id = first.dns(origin, _resolve(dns_address))["job_id"]
            second_id = second.dns(origin, _resolve(dns_address))["job_id"]
            first_pid = self._capture((old_peer, old_peer, new_peer, new_peer), on_first_denial)
            second_pid = self._capture(
                (old_peer, new_peer),
                lambda item: second_connects.append(second.audit_blocked_test_connect(**item)),
            )

        records = [json.loads(record.getMessage()) for record in audit.records]
        self.assertNotEqual(first_id, second_id)
        self.assertNotEqual(first_pid, second_pid)
        first_events = [record for record in records if record["job_id"] == first_id]
        second_events = [record for record in records if record["job_id"] == second_id]
        self.assertEqual(len(records), len(first_events) + len(second_events))
        self.assertEqual(
            [(record["event"], record["reason"]) for record in first_events],
            _DNS_CHANGE_CHAIN,
        )
        self.assertEqual([record["sequence"] for record in first_events], list(range(1, 8)))
        self.assertEqual(first_events[5]["destination"], {"scheme": "http", "host": "other.invalid", "port": http_port})
        self.assertEqual([record["dns_sequence"] for record in first_connects], [1, 3, 3, None])
        self.assertEqual([record["pid"] for record in first_connects], [first_pid] * 4)
        self.assertEqual([record["sequence"] for record in second_events], [1, 2, 3])
        self.assertEqual([record["reason"] for record in second_connects], ["matched_scope", "peer_mismatch"])
        self.assertEqual([record["dns_sequence"] for record in second_connects], [1, 1])
        self.assertEqual([record["pid"] for record in second_connects], [second_pid] * 2)
        self.assertTrue(all(record["outbound"] == "blocked" for record in records))
        self.assertTrue(all(record["syscall_error"] == "EPERM" for record in first_connects + second_connects))
        print("Loopback DNS changes, HTTP redirects and kernel denials were correlated by job ID")

    def capture_job_chain(self, job_id, deny_run, ready, old_answer, new_answer):
        from egress_audit import EgressReplay

        with _loopback_services((old_answer, new_answer)) as (dns_address, http_port):
            origin = f"http://fixture.invalid:{http_port}/start"
            ready.wait()
            request_id, returned_id = deny_run(job_id)
            self.assertEqual(returned_id, job_id)
            replay = EgressReplay(origin, job_id=UUID(hex=returned_id))
            old_peer = (socket.AF_INET, old_answer, http_port)
            new_peer = (socket.AF_INET, new_answer, http_port)
            peers = (old_peer, old_peer, new_peer, new_peer)
            connects = []

            def on_denied(observation):
                connects.append(replay.audit_blocked_test_connect(**observation))
                if len(connects) == 1:
                    # Both jobs must have a live tracee and an accepted DNS snapshot here.
                    ready.wait()
                    replay.dns(origin, _resolve(dns_address))
                elif len(connects) == 3:
                    replay.redirect(origin, _redirect_location(http_port))

            with self.assertLogs("uvicorn.error", "INFO") as audit:
                replay.dns(origin, _resolve(dns_address))
                pid = self._capture(peers, on_denied)

        records = [json.loads(record.getMessage()) for record in audit.records]
        self.assertEqual([record["sequence"] for record in records], list(range(1, 8)))
        self.assertEqual(
            [(record["event"], record["reason"]) for record in records],
            _DNS_CHANGE_CHAIN,
        )
        self.assertEqual(records[5]["destination"], {"scheme": "http", "host": "other.invalid", "port": http_port})
        self.assertEqual([record for record in records if record["event"] == "connect_attempt"], connects)
        self.assertEqual([record["dns_sequence"] for record in connects], [1, 3, 3, None])
        self.assertEqual(
            [(record["peer_ip"], record["peer_port"], record["pid"]) for record in connects],
            [(ip, port, pid) for _, ip, port in peers],
        )
        self.assertTrue(all(record["syscall_error"] == "EPERM" for record in connects))
        self.assertTrue(all(record["job_id"] == job_id and record["outbound"] == "blocked" for record in records))
        return request_id, records


def capture_concurrent_job_chains(job_ids, deny_run):
    # Separate single-threaded workers can fork tracees while their jobs overlap.
    context = multiprocessing.get_context("fork")
    ready = context.Barrier(2, timeout=5)
    workers = []

    def capture(sender, job_id, answers):
        with sender:
            result = RunnerConnectTraceTests().capture_job_chain(job_id, deny_run, ready, *answers)
            sender.send(result)

    try:
        answer_pairs = ((_OLD_ANSWER, _NEW_ANSWER), (_NEW_ANSWER, _OLD_ANSWER))
        for job_id, answers in zip(job_ids, answer_pairs, strict=True):
            receiver, sender = context.Pipe(duplex=False)
            with sender:
                worker = context.Process(target=capture, args=(sender, job_id, answers))
                worker.start()
            workers.append((worker, receiver))

        chains = {}
        for worker, receiver in workers:
            if not receiver.poll(15):
                raise TimeoutError("Timed out waiting for a concurrent Runner audit chain")
            request_id, records = receiver.recv()
            worker.join(timeout=2)
            if worker.exitcode != 0 or request_id in chains:
                raise AssertionError("Concurrent Runner audit worker failed or repeated a request ID")
            chains[request_id] = records
        return chains
    finally:
        for worker, receiver in workers:
            receiver.close()
            if worker.is_alive():
                worker.kill()
            worker.join()


if __name__ == "__main__":
    unittest.main()
