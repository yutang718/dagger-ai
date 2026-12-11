"""Linux kernel egress guard inherited by the Runner and its descendants."""

from pathlib import Path
import ctypes
import errno
import os
import socket
import sys


_SCMP_ACT_ALLOW = 0x7FFF0000
_SCMP_ACT_ERRNO = 0x00050000
_SCMP_CMP_NE = 1


class _Argument(ctypes.Structure):
    _fields_ = [
        ("index", ctypes.c_uint),
        ("comparison", ctypes.c_int),
        ("value", ctypes.c_uint64),
        ("mask", ctypes.c_uint64),
    ]


def _bind(lib):
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint,
        ctypes.POINTER(_Argument),
    ]
    lib.seccomp_rule_add_array.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    return lib


def _check(result, operation):
    if result < 0:
        raise OSError(-result, f"{operation}: {os.strerror(-result)}")


def deny_ip_egress():
    """Allow Unix-domain control sockets and deny other socket families."""
    if sys.platform != "linux":
        raise RuntimeError("Runner isolation requires Linux")
    # Apply before server startup. All later threads and exec'd processes inherit it.
    if sum(1 for _ in Path("/proc/self/task").iterdir()) != 1:
        raise RuntimeError("Install the Runner egress guard before creating threads")
    lib = _bind(ctypes.CDLL("libseccomp.so.2"))
    context = lib.seccomp_init(_SCMP_ACT_ALLOW)
    if not context:
        raise RuntimeError("Could not allocate the Runner seccomp filter")

    def deny(name, argument=None):
        syscall = lib.seccomp_syscall_resolve_name(name)
        _check(syscall, f"resolve {name.decode()}")
        _check(lib.seccomp_rule_add_array(
            context, _SCMP_ACT_ERRNO | errno.EPERM, syscall,
            int(argument is not None), argument,
        ), f"filter {name.decode()}")

    try:
        non_unix = _Argument(0, _SCMP_CMP_NE, socket.AF_UNIX, 0)
        deny(b"socket", non_unix)
        deny(b"socketpair", non_unix)
        # The Runner accepts the control socket. It never initiates connections.
        deny(b"connect")
        # Retain Docker's default profile and prevent asynchronous socket creation.
        for syscall in (b"io_uring_setup", b"io_uring_enter", b"io_uring_register", b"pidfd_getfd"):
            deny(syscall)
        _check(lib.seccomp_load(context), "load Runner seccomp filter")
    finally:
        lib.seccomp_release(context)
