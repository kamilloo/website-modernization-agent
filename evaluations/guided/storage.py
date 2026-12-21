"""Private, exclusive bookkeeping shared by the guided stages."""

import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

from website_modernization.discovery.store import Store, directory

from .custody import digest, private_dir, write_exclusive


def now():
    return datetime.now(UTC)


def read(path: Path):
    with directory(path.parent) as parent:
        private_dir(parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > 256 * 1024**2
            ):
                raise ValueError("unsafe private evidence file")
            raw = stream.read(info.st_size + 1)
        if len(raw) != info.st_size:
            raise ValueError("private evidence file changed")
        return raw


def load(path):
    return json.loads(read(path))


def write(path, value, *, replace=False):
    data = (
        value
        if isinstance(value, bytes)
        else (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
    )
    with directory(path.parent) as parent:
        private_dir(parent)
        if replace:
            Store(parent)._atomic(parent, path.name, data, replace=True)
            os.fsync(parent)
        else:
            write_exclusive(parent, path.name, data)
    return digest(data)


def inventory(root):
    files = {}
    for folder, dirs, names in os.walk(root, followlinks=False):
        for name in dirs:
            with directory(Path(folder) / name) as fd:
                private_dir(fd)
        for name in sorted(names):
            path = Path(folder) / name
            files[path.relative_to(root).as_posix()] = digest(read(path))
    return files


def mkdir(path):
    path.mkdir(mode=0o700)
    with directory(path.parent) as fd:
        private_dir(fd)
        os.fsync(fd)
