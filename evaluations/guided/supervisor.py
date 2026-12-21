"""Private per-case process supervisor. This module has no acquisition entry point."""

import json
import os
import signal
import stat
import sys
from datetime import datetime, timezone
from enum import Enum
from subprocess import DEVNULL, Popen
from time import monotonic, sleep


class Outcome(Enum):
    CLEAN = 0
    STOP = 1


# Linux parent-death guard. The worker must exit if the supervisor vanishes
# before or after this wrapper arms the guard. exec preserves the worker PID.
WORKER_BOOTSTRAP = """
import ctypes
import os
import signal
import sys

parent = int(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
if os.getppid() != parent or libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
    raise SystemExit(125)
if os.getppid() != parent:
    raise SystemExit(125)
os.execvp(sys.argv[2], sys.argv[2:])
"""


class ProcessSupervisor:
    def __init__(self, path, *, now=lambda: datetime.now(timezone.utc), journal_sync=os.fsync):
        self.path = path
        self.now = now
        self.sync = journal_sync
        self.fd = None
        self.child = None

    def __enter__(self):
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(self.fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            os.close(self.fd)
            self.fd = None
            raise PermissionError("case control requires an owner-only directory")
        return self

    def __exit__(self, *args):
        try:
            self.terminate()
        finally:
            os.close(self.fd)
            self.fd = None

    def record(self, name, **facts):
        # Exclusive first write. Keep any partial record as a fail-closed claim.
        fd = os.open(
            name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.fd
        )
        with os.fdopen(fd, "wb") as stream:
            record = {"utc": self.now().isoformat(), **facts}
            stream.write(json.dumps(record, sort_keys=True).encode() + b"\n")
            stream.flush()
            self.sync(stream.fileno())
        self.sync(self.fd)

    def request_cancel(self):
        self.record("cancel.json", state="operator_cancelled")

    def cancelled(self):
        for marker in ("cancel.json", "stop.json"):
            try:
                os.stat(marker, dir_fd=self.fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            return True
        return False

    def _signal(self, sig):
        try:
            os.killpg(self.child.pid, sig)
        except ProcessLookupError:
            pass

    def terminate(self):
        if self.child is None:
            return
        try:
            self._signal(signal.SIGTERM)
            sleep(0.10)
        finally:
            try:
                self._signal(signal.SIGKILL)
                self.child.wait(timeout=3)
            finally:
                self.child = None

    def worker(self, lane, command, window, seconds, cancelled):
        def stopped(reason):
            self.record(lane + "-supervisor-stop.json", lane=lane, reason=reason)
            return Outcome.STOP

        start, deadline = window
        now = self.now()
        if cancelled():
            return stopped("operator_cancellation")
        if not start <= now < deadline:
            return stopped("approval_window")
        expiry = monotonic() + min(seconds, (deadline - now).total_seconds())
        self.record(lane + "-start.json", lane=lane)

        def cutoff():
            if cancelled():
                return "operator_cancellation"
            if not start <= self.now() < deadline:
                return "approval_window"
            if monotonic() >= expiry:
                return "lane_budget"
            return None

        if reason := cutoff():
            return stopped(reason)
        fd = os.open(
            lane + ".log",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=self.fd,
        )
        with os.fdopen(fd, "wb") as output:
            self.child = Popen(
                [sys.executable, "-c", WORKER_BOOTSTRAP, str(os.getpid()), *command],
                stdin=DEVNULL,
                stdout=output,
                stderr=output,
                start_new_session=True,
                close_fds=True,
            )
            while True:
                if reason := cutoff():
                    return stopped(reason)
                status = os.waitid(os.P_PID, self.child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if status is not None:
                    # Hold the leader PID until stray descendants in its group are stopped.
                    self._signal(signal.SIGKILL)
                    code = self.child.wait(timeout=3)
                    self.child = None
                    break
                sleep(0.02)
            output.flush()
            self.sync(output.fileno())
        self.record(lane + "-exit.json", lane=lane, exit_code=code)
        if reason := cutoff():
            return stopped(reason)
        if code < 0:
            return stopped("worker_signal")
        return Outcome.CLEAN if code == 0 else Outcome.STOP
