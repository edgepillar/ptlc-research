"""Identify a selected object's mount without following its final symlink."""

import os
import stat
import sys


def mount_id(path, observed):
    """Check Linux mount membership separately from the object's device number."""
    if sys.platform != "linux":
        return observed.st_dev

    flags = getattr(os, "O_PATH", None)
    if flags is None:
        raise ValueError("mount identity requires descriptor inspection")
    descriptor = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        expected = (observed.st_dev, observed.st_ino, stat.S_IFMT(observed.st_mode), observed.st_uid)
        actual = (opened.st_dev, opened.st_ino, stat.S_IFMT(opened.st_mode), opened.st_uid)
        if actual != expected:
            raise ValueError("selected object changed during mount inspection")
        with open(f"/proc/self/fdinfo/{descriptor}", "rb") as stream:
            raw = stream.read(4097)
        values = [line.removeprefix(b"mnt_id:").strip()
                  for line in raw.splitlines() if line.startswith(b"mnt_id:")]
        if len(raw) > 4096 or len(values) != 1 or not (0 < len(values[0]) <= 20 and values[0].isdigit()):
            raise ValueError("mount identity is unavailable")
        identifier = int(values[0])
        if identifier <= 0:
            raise ValueError("mount identity is unavailable")
        return identifier
    finally:
        os.close(descriptor)
