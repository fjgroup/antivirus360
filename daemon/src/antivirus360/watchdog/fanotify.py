"""Minimal fanotify binding (Linux) with a testable event parser."""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import select
import struct
from pathlib import Path

FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_CLASS_NOTIF = 0x00000000

FAN_MARK_ADD = 0x00000001
FAN_MARK_MOUNT = 0x00000010

FAN_MODIFY = 0x00000002
FAN_CLOSE_WRITE = 0x00000008
FAN_Q_OVERFLOW = 0x00004000

AT_FDCWD = -100
EVENT_HEADER = struct.Struct("=IBBHQii")  # event_len, vers, reserved, metadata_len, mask, fd, pid


def parse_events(data: bytes) -> list[tuple[int, int, int]]:
    """Returns [(mask, fd, pid)] from a fanotify read buffer."""
    events: list[tuple[int, int, int]] = []
    offset = 0
    while offset + EVENT_HEADER.size <= len(data):
        event_len, _vers, _reserved, _metadata_len, mask, fd, pid = EVENT_HEADER.unpack_from(
            data, offset
        )
        if event_len < EVENT_HEADER.size or offset + event_len > len(data):
            break
        events.append((mask, fd, pid))
        offset += event_len
    return events


class FanotifySource:
    """Marks a mount and yields paths of FAN_CLOSE_WRITE events."""

    def __init__(self, paths: list[str | Path], mask: int = FAN_CLOSE_WRITE) -> None:
        if platform.system() != "Linux":
            raise OSError(errno.ENOSYS, "fanotify solo está disponible en Linux")
        if not paths:
            raise ValueError("se requiere al menos una ruta")
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        self._libc.fanotify_init.restype = ctypes.c_int
        self._libc.fanotify_mark.argtypes = [
            ctypes.c_int,
            ctypes.c_uint,
            ctypes.c_uint64,
            ctypes.c_int,
            ctypes.c_char_p,
        ]
        self._libc.fanotify_mark.restype = ctypes.c_int

        self.fd = self._libc.fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY | os.O_LARGEFILE)
        if self.fd < 0:
            code = ctypes.get_errno()
            raise OSError(code, f"fanotify_init: {os.strerror(code)} (¿CAP_SYS_ADMIN?)")

        for path in paths:
            target = str(Path(path).resolve())
            result = self._libc.fanotify_mark(
                self.fd, FAN_MARK_ADD | FAN_MARK_MOUNT, mask, AT_FDCWD, target.encode()
            )
            if result != 0:
                code = ctypes.get_errno()
                os.close(self.fd)
                raise OSError(code, f"fanotify_mark({target}): {os.strerror(code)}")
        self.overflow = False

    def read(self, timeout: float) -> list[str]:
        readable, _, _ = select.select([self.fd], [], [], timeout)
        if not readable:
            return []
        try:
            data = os.read(self.fd, 64 * 1024)
        except BlockingIOError:
            return []
        paths: list[str] = []
        for mask, event_fd, _pid in parse_events(data):
            if mask & FAN_Q_OVERFLOW:
                self.overflow = True
                continue
            if event_fd < 0:
                continue
            try:
                path = os.readlink(f"/proc/self/fd/{event_fd}")
            except OSError:
                path = ""
            finally:
                os.close(event_fd)
            if path and (mask & FAN_CLOSE_WRITE):
                paths.append(path)
        return paths

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self) -> "FanotifySource":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
