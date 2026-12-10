"""Start the Runner after installing the fail-closed egress guard."""

from pathlib import Path
import os
import socket
import stat

if __package__:
    from .isolation import deny_ip_egress
else:
    from isolation import deny_ip_egress


def main():
    for _, name in socket.if_nameindex():
        flags = int((Path("/sys/class/net") / name / "flags").read_text(), 16)
        if flags & 0x1 and not flags & 0x8:  # IFF_UP and IFF_LOOPBACK
            raise SystemExit("Runner requires a namespace without active non-loopback interfaces")
    control = Path("/run/dagger-runner")
    try:
        info = control.lstat()
    except OSError as error:
        raise SystemExit(f"Runner socket directory unavailable: {error}") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SystemExit("Runner socket directory must be private and owned by the Runner user")
    try:
        deny_ip_egress()
    except (OSError, RuntimeError) as error:
        raise SystemExit(f"Runner egress guard failed to load: {error}") from None

    import uvicorn

    uvicorn.run("runner:app", uds=str(control / "runner.sock"))


if __name__ == "__main__":
    main()
