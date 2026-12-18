"""Minimal fanotify binding (Linux) with a testable event parser."""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import select
import struct
from pathlib import Path, PurePosixPath

FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_CLASS_NOTIF = 0x00000000

FAN_MARK_ADD = 0x00000001
FAN_MARK_MOUNT = 0x00000010
# A nivel de superbloque: recibe eventos aunque el daemon viva en un mount
# namespace distinto (systemd) al de los tenants.
FAN_MARK_FILESYSTEM = 0x00000100

FAN_MODIFY = 0x00000002
FAN_CLOSE_WRITE = 0x00000008
FAN_MOVED_TO = 0x00000080
FAN_Q_OVERFLOW = 0x00004000

# Renombrar/mover un archivo dentro del árbol vigilado no genera CLOSE_WRITE:
# sin MOVED_TO, soltar un webshell con `mv` pasa desapercibido.
WATCH_MASK = FAN_CLOSE_WRITE | FAN_MOVED_TO


def interesting_event(mask: int) -> bool:
    return bool(mask & WATCH_MASK)

AT_FDCWD = -100
EVENT_HEADER = struct.Struct("=IBBHQii")  # event_len, vers, reserved, metadata_len, mask, fd, pid

# Seudofilesystems que no contienen archivos de sitios: marcarlos solo añade ruido.
PSEUDO_FILESYSTEMS = {
    "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "securityfs",
    "debugfs", "tracefs", "bpf", "pstore", "configfs", "fusectl", "hugetlbfs",
    "autofs", "binfmt_misc", "devtmpfs", "rpc_pipefs", "nsfs",
}


def mount_points_under(root: str | Path, mountinfo: str) -> list[PurePosixPath]:
    """Mount points at or below root plus the mount that contains root.

    ApisCP monta cada sitio (``/home/virtual/siteN/fst``) como bind mount
    independiente: marcar solo el mount de ``/home/virtual`` no vería sus
    escrituras.
    """
    root_posix = PurePosixPath(Path(root).as_posix())
    found: set[PurePosixPath] = set()
    containing: PurePosixPath | None = None
    for line in mountinfo.splitlines():
        pre, _, post = line.partition(" - ")
        fields = pre.split()
        if len(fields) < 5 or not post:
            continue
        mountpoint = PurePosixPath(fields[4])
        fstype = post.split()[0] if post.split() else ""
        if fstype in PSEUDO_FILESYSTEMS:
            continue
        if mountpoint == root_posix or root_posix in mountpoint.parents:
            # Los .socket internos de cada sitio (systemd, proc, cgroup) no
            # contienen código web y solo añaden marcas y ruido.
            if ".socket" in mountpoint.parts:
                continue
            found.add(mountpoint)
        elif mountpoint == PurePosixPath("/") or mountpoint in root_posix.parents:
            if containing is None or len(mountpoint.parts) > len(containing.parts):
                containing = mountpoint
    if containing is not None:
        found.add(containing)
    return sorted(found)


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

    def __init__(self, paths: list[str | Path], mask: int = WATCH_MASK) -> None:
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

        self.paths = [Path(path) for path in paths]
        self.mask = mask
        self.mounts: list[str] = []
        self.mark_errors: list[str] = []
        self.degraded: list[str] = []
        targets = self._targets()
        for target in targets:
            self._mark(target, filesystem=self._filesystem_mark(target))
        if not self.mounts and self.mask & FAN_MOVED_TO:
            # Kernels antiguos (o grupos sin FAN_REPORT_FID) rechazan
            # FAN_MOVED_TO: se conserva FAN_CLOSE_WRITE en vez de perder el
            # watchdog entero.
            self.mask &= ~FAN_MOVED_TO
            self.mark_errors.clear()
            self.degraded.append("FAN_MOVED_TO no soportado; solo FAN_CLOSE_WRITE")
            for target in targets:
                self._mark(target, filesystem=self._filesystem_mark(target))
        if not self.mounts:
            os.close(self.fd)
            detail = "; ".join(self.mark_errors[:6]) if self.mark_errors else "sin mounts"
            raise OSError(errno.EINVAL, f"fanotify: no se pudo marcar ningún mount ({detail})")
        self.overflow = False

    def _filesystem_mark(self, target: Path) -> bool:
        """True para mounts de sitio: se marcan por superbloque, no por mount."""
        return any(
            target != path and path in target.parents for path in self.paths
        )

    def _mark(self, target: Path, *, filesystem: bool = False) -> bool:
        flags = FAN_MARK_ADD | (FAN_MARK_FILESYSTEM if filesystem else FAN_MARK_MOUNT)
        result = self._libc.fanotify_mark(
            self.fd, flags, self.mask, AT_FDCWD, str(target).encode()
        )
        if result != 0 and filesystem:
            # Kernel sin FAN_MARK_FILESYSTEM: se intenta al menos el mount.
            result = self._libc.fanotify_mark(
                self.fd, FAN_MARK_ADD | FAN_MARK_MOUNT, self.mask, AT_FDCWD, str(target).encode()
            )
        if result != 0:
            code = ctypes.get_errno()
            self.mark_errors.append(f"{target}: {os.strerror(code)}")
            return False
        self.mounts.append(str(target))
        return True

    def _targets(self) -> list[Path]:
        try:
            mountinfo = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
        except OSError:
            mountinfo = ""
        targets: list[Path] = []
        for path in self.paths:
            if mountinfo:
                targets.extend(mount_points_under(path, mountinfo))
            else:
                targets.append(Path(path).resolve())
        return list(dict.fromkeys(targets))

    def refresh_mounts(self) -> list[str]:
        """Marca en caliente sitios montados después de arrancar el daemon."""
        added: list[str] = []
        for target in self._targets():
            if str(target) in self.mounts:
                continue
            if self._mark(target, filesystem=self._filesystem_mark(target)):
                added.append(str(target))
        return added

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
            if path and interesting_event(mask):
                paths.append(path)
        return paths

    def consume_overflow(self) -> bool:
        """Devuelve si hubo FAN_Q_OVERFLOW desde la última lectura y reinicia la bandera."""
        seen = self.overflow
        self.overflow = False
        return seen

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self) -> "FanotifySource":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
