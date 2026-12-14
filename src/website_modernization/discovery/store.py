"""Bounded private file storage through directory descriptors (Linux)."""

import os
import stat
import sys
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from typing import Iterator
from uuid import UUID, uuid4

from pydantic import BaseModel

from ..models._json import strict_json
from .contracts import (
    BATCH_CAP,
    DISCOVERY_SCHEMA,
    MIB,
    REPORT_CAP,
    RUN_CAP,
    TOOL_CAPS,
    TOOL_VERSIONS,
    ArtifactRef,
    FileKind,
    RunManifest,
    ToolID,
)

DIRECTORY = getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
SUBDIRECTORIES = ("tools", "audits", "qualifications", "candidates")


class UnsupportedDiscoverySchema(ValueError):
    """An earlier or unknown discovery schema needs its original reader."""


@contextmanager
def directory(path: Path, *, create: bool = False) -> Iterator[int]:
    if sys.platform != "linux" or not DIRECTORY:
        raise OSError("Private artifact storage requires supported Linux descriptor controls.")
    # Walk each component through a pinned parent descriptor.
    if ".." in path.parts:
        raise ValueError("Parent traversal in output path.")
    parts = path.absolute().parts
    fd = os.open(parts[0], DIRECTORY)
    try:
        for index, name in enumerate(parts[1:], 2):
            if create and index == len(parts):
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(name, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def cap(kind: FileKind, tool_id: ToolID | None) -> int:
    if kind == "tools":
        if tool_id is None:
            raise ValueError("Tool reference requires tool ID.")
        return TOOL_CAPS[tool_id]
    return REPORT_CAP if kind in {"audits", "qualifications", "candidates"} else BATCH_CAP


@contextmanager
def private_directory(parent: int, name: str) -> Iterator[int]:
    fd = os.open(name, DIRECTORY, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise OSError("Unsafe private run directory.")
        yield fd
    finally:
        os.close(fd)


class Store:
    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.bytes = 0
        self.manifest_size = 0

    @classmethod
    @contextmanager
    def create(cls, output: Path, run_id: UUID) -> Iterator["Store"]:
        with directory(output, create=True) as parent:
            info = os.fstat(parent)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022 or os.listdir(parent):
                raise OSError("Output directory must be empty and operator-owned.")
            os.mkdir(str(run_id), 0o700, dir_fd=parent)
            with private_directory(parent, str(run_id)) as fd:
                for name in SUBDIRECTORIES:
                    os.mkdir(name, 0o700, dir_fd=fd)
                yield cls(fd)

    @classmethod
    @contextmanager
    def open(cls, path: Path) -> Iterator["Store"]:
        with directory(path.parent) as parent, private_directory(parent, path.name) as fd:
            yield cls(fd)

    def _atomic(self, fd: int, name: str, raw: bytes, *, replace: bool = False) -> None:
        temporary = "." + uuid4().hex
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        file_fd = os.open(temporary, flags, 0o600, dir_fd=fd)
        try:
            with os.fdopen(file_fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            if replace:
                os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
            else:
                os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            try:
                os.unlink(temporary, dir_fd=fd)
            except FileNotFoundError:
                pass

    @contextmanager
    def _location(self, kind: FileKind, identity: UUID) -> Iterator[tuple[int, str]]:
        if kind in SUBDIRECTORIES:
            with private_directory(self.fd, kind) as child:
                yield child, str(identity) + ".json"
        else:
            yield self.fd, kind + ".json"

    def write(
        self,
        kind: FileKind,
        identity: UUID,
        model: BaseModel,
        tool_id: ToolID | None = None,
        *,
        raw: bytes | None = None,
    ) -> ArtifactRef:
        raw = raw if raw is not None else serialize(model)
        if len(raw) > cap(kind, tool_id) or self.bytes + len(raw) > RUN_CAP:
            raise OSError("Private artifact storage limit exceeded.")
        with self._location(kind, identity) as (fd, name):
            self._atomic(fd, name, raw)
        self.bytes += len(raw)
        return reference(kind, identity, raw, tool_id)

    def manifest(self, value: RunManifest) -> None:
        raw = serialize(value)
        total = self.bytes - self.manifest_size + len(raw)
        if len(raw) > BATCH_CAP or total > RUN_CAP:
            raise OSError("Run manifest exceeds storage limit.")
        self._atomic(self.fd, "run.json", raw, replace=bool(self.manifest_size))
        self.bytes, self.manifest_size = total, len(raw)

    def _read(self, fd: int, name: str, limit: int) -> bytes:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > limit
            ):
                raise OSError("Unsafe or oversized artifact.")
            raw = stream.read(limit + 1)
        if len(raw) > limit or len(raw) != info.st_size:
            raise ValueError("Artifact size changed.")
        return raw

    def read(self, ref: ArtifactRef) -> bytes:
        limit = cap(ref.kind, ref.tool_id)
        if ref.bytes > limit:
            raise ValueError("Reference exceeds file limit.")
        with self._location(ref.kind, ref.identity) as (fd, name):
            raw = self._read(fd, name, ref.bytes)
        if len(raw) != ref.bytes or sha256(raw).hexdigest() != ref.sha256:
            raise ValueError("Artifact integrity check failed.")
        strict_json(raw, max_nodes=500_000, max_string=3 * MIB)
        return raw

    def load_manifest(self, expected_sha256: str | None = None) -> RunManifest:
        raw = self._read(self.fd, "run.json", BATCH_CAP)
        if expected_sha256 is not None and sha256(raw).hexdigest() != expected_sha256:
            raise ValueError("Run manifest integrity mismatch.")
        document = strict_json(raw, max_nodes=10_000, max_string=4096)
        if document.get("schema_version") != DISCOVERY_SCHEMA:
            raise UnsupportedDiscoverySchema(
                "Unsupported discovery schema. Use the original pinned reader offline."
            )
        return RunManifest.model_validate_json(raw)


def serialize(model: BaseModel) -> bytes:
    return model.model_dump_json().encode("utf-8") + b"\n"


def reference(
    kind: FileKind, identity: UUID, raw: bytes, tool_id: ToolID | None = None
) -> ArtifactRef:
    return ArtifactRef(
        kind=kind,
        identity=identity,
        sha256=sha256(raw).hexdigest(),
        bytes=len(raw),
        tool_id=tool_id,
        tool_version=TOOL_VERSIONS[tool_id] if tool_id else None,
    )
