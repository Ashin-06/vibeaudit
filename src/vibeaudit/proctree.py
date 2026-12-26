"""Start an untrusted child process and keep hold of everything it starts: which processes are still alive, which TCP
connections they have open, and whether the whole tree is really gone at the end.

Windows: a job object, assigned while the process is still suspended, so no child can escape it.
Linux: the process group, plus any process that still carries the marker variable the server was started with (a child
that calls setsid leaves the group but keeps its environment).
macOS and other POSIX: the process group only; a child that calls setsid is not seen."""
from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

Endpoint = Tuple[str, int]
MARKER = "VIBEAUDIT_RUN_ID"
LINUX = sys.platform.startswith("linux")
WINDOWS = os.name == "nt"
CREATE_SUSPENDED, KILL_ON_JOB_CLOSE, LISTEN_WIN = 0x4, 0x2000, 2
LSOF_REMOTE = re.compile(r"->\[?([0-9A-Fa-f:.]{2,45})\]?:(\d{1,5})\b")


class _Job:
    """A Windows job object: every descendant of the process belongs to it and dies with it."""

    def __init__(self) -> None:
        ptr, u32 = ctypes.c_void_p, ctypes.c_uint32
        self.k32: Any = getattr(ctypes, "WinDLL")("kernel32", use_last_error=True)  # noqa: B009 - Windows only
        self.k32.CreateJobObjectW.restype = ptr
        self.k32.CreateJobObjectW.argtypes = [ptr, ptr]
        self.k32.AssignProcessToJobObject.argtypes = [ptr, ptr]
        self.k32.SetInformationJobObject.argtypes = [ptr, ctypes.c_int, ptr, u32]
        self.k32.QueryInformationJobObject.argtypes = [ptr, ctypes.c_int, ptr, u32, ptr]
        self.k32.TerminateJobObject.argtypes = [ptr, u32]
        self.k32.CloseHandle.argtypes = [ptr]
        self.handle = self.k32.CreateJobObjectW(None, None)
        if not self.handle:
            raise OSError("CreateJobObjectW failed")
        self.assigned = False
        # JOBOBJECT_EXTENDED_LIMIT_INFORMATION: LimitFlags is the DWORD after two 64-bit times
        info = ctypes.create_string_buffer(144 if ctypes.sizeof(ptr) == 8 else 112)
        struct.pack_into("<I", info, 16, KILL_ON_JOB_CLOSE)
        self.k32.SetInformationJobObject(self.handle, 9, info, len(info))

    def assign_and_resume(self, proc: "subprocess.Popen[bytes]") -> None:
        handle = int(getattr(proc, "_handle"))  # noqa: B009 - Windows only
        self.assigned = bool(self.k32.AssignProcessToJobObject(self.handle, handle))
        resume = getattr(ctypes, "WinDLL")("ntdll").NtResumeProcess  # noqa: B009
        resume.argtypes = [ctypes.c_void_p]
        resume(handle)

    def pids(self) -> Set[int]:
        n, word = 1024, ctypes.sizeof(ctypes.c_void_p)
        buf = ctypes.create_string_buffer(8 + n * word)
        if not self.k32.QueryInformationJobObject(self.handle, 3, buf, len(buf), None):  # 3: JobObjectBasicProcessIdList
            return set()
        count = min(n, struct.unpack_from("<I", buf, 4)[0])
        return set(struct.unpack_from(f"<{count}{'Q' if word == 8 else 'I'}", buf, 8))

    def kill(self) -> None:
        self.k32.TerminateJobObject(self.handle, 1)

    def close(self) -> None:
        self.k32.CloseHandle(self.handle)


def _linux_pids(pgid: int, marker: str) -> Set[int]:
    """Live (not zombie) processes of the group, and those started with the marker in their environment."""
    out: Set[int] = set()
    want = f"{MARKER}={marker}".encode()
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as fh:
                state, _ppid, pgrp = fh.read(65536).rpartition(b")")[2].split()[:3]
            if state in (b"Z", b"X"):
                continue
            if int(pgrp) == pgid:
                out.add(int(name))
                continue
            with open(f"/proc/{name}/environ", "rb") as fh:
                if want in fh.read(1_048_576).split(b"\0"):
                    out.add(int(name))
        except (OSError, ValueError, IndexError):
            continue
    return out


def _plain(ip: str) -> str:
    """The address, with an IPv4-mapped IPv6 address written as IPv4."""
    addr = ipaddress.ip_address(ip)
    return str(getattr(addr, "ipv4_mapped", None) or addr)


def _hex_ip(text: str) -> str:
    raw = b"".join(struct.pack("=I", int(text[i:i + 8], 16)) for i in range(0, len(text), 8))
    return _plain(socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw))


def _linux_connections(pids: Set[int]) -> Set[Endpoint]:
    out: Set[Endpoint] = set()
    for pid in pids:
        inodes = set()
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                try:
                    link = os.readlink(f"/proc/{pid}/fd/{fd}")
                except OSError:
                    continue
                if link.startswith("socket:["):
                    inodes.add(link[8:-1])
        except OSError:
            continue
        for table in ("tcp", "tcp6") if inodes else ():
            try:
                with open(f"/proc/{pid}/net/{table}", encoding="ascii") as fh:
                    rows = [ln.split() for ln in fh.readlines()[1:]]
            except OSError:
                continue
            listening = {r[1].rpartition(":")[2] for r in rows if len(r) >= 10 and r[3] == "0A"}
            for r in rows:
                if len(r) < 10:
                    continue
                ip, _, port = r[2].rpartition(":")
                if r[9] in inodes and int(port, 16) and r[1].rpartition(":")[2] not in listening:
                    out.add((_hex_ip(ip), int(port, 16)))
    return out


def _windows_connections(pids: Set[int]) -> Set[Endpoint]:
    table: Any = getattr(ctypes, "WinDLL")("iphlpapi").GetExtendedTcpTable  # noqa: B009 - Windows only
    out: Set[Endpoint] = set()
    for family, row in ((socket.AF_INET, "<6I"), (socket.AF_INET6, "<16sII16sIIII")):
        size = ctypes.c_uint32(0)
        table(None, ctypes.byref(size), False, int(family), 5, 0)  # 5: TCP_TABLE_OWNER_PID_ALL
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = ctypes.c_uint32(len(buf))
        if table(buf, ctypes.byref(size), False, int(family), 5, 0) != 0:
            continue  # the table grew between the two calls; the next poll reads it
        count, step = struct.unpack_from("<I", buf, 0)[0], struct.calcsize(row)
        max_rows = max(0, (len(buf) - 4) // step)
        count = min(count, max_rows)
        rows = []
        for i in range(count):
            v = struct.unpack_from(row, buf, 4 + i * step)
            if family == socket.AF_INET:
                state, _laddr, lport, raddr, rport, pid = v
                remote = socket.inet_ntoa(struct.pack("<I", raddr))
            else:
                _laddr, _ls, lport, raddr, _rs, rport, state, pid = v
                remote = socket.inet_ntop(socket.AF_INET6, raddr)
            if pid in pids:
                rows.append((state, lport, remote, socket.ntohs(rport & 0xFFFF)))
        listening = {r[1] for r in rows if r[0] == LISTEN_WIN}
        out.update((_plain(ip), port) for state, lport, ip, port in rows
                   if state != LISTEN_WIN and port and lport not in listening)
    return out


class Tree:
    """One child process and everything it starts."""

    def __init__(self, argv: List[str], env: Dict[str, str], cwd: Optional[str] = None) -> None:
        self.marker = uuid.uuid4().hex
        self.job: Optional[_Job] = _Job() if WINDOWS else None
        kw: Dict[str, Any] = {"start_new_session": True}
        if WINDOWS:
            kw = {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | CREATE_SUSPENDED}
            if not re.search(r"[\\/.]", argv[0]):  # CreateProcess finds npx.cmd only by its full name
                argv = [shutil.which(argv[0]) or argv[0], *argv[1:]]
        try:
            self.proc = subprocess.Popen(  # noqa: S603 - the user's own server command, shell=False
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, cwd=cwd,
                env={**env, MARKER: self.marker}, **kw)
        except BaseException:
            if self.job:
                self.job.close()
            raise
        if self.job:
            self.job.assign_and_resume(self.proc)

    @property
    def scope(self) -> str:
        """What `pids` and `stop` can see, in words for a report."""
        if WINDOWS:
            return "every descendant process (Windows job object)"
        return "the process group and every process carrying this run's marker variable" if LINUX else \
            "the process group (a child that started its own session is not seen)"

    def pids(self) -> Set[int]:
        """The processes of the tree that are still running."""
        if self.job is not None and self.job.assigned:
            return self.job.pids()
        if WINDOWS:
            return {self.proc.pid} if self.proc.poll() is None else set()
        self.proc.poll()  # reap the leader, or it stays a zombie in its group
        if LINUX:
            return _linux_pids(self.proc.pid, self.marker)
        try:
            getattr(os, "killpg")(self.proc.pid, 0)  # noqa: B009 - POSIX only
        except OSError:
            return set()
        return {self.proc.pid}

    def connections(self) -> Set[Endpoint]:
        """Remote ends of the tree's open TCP connections. UDP (and so DNS) is not covered."""
        if WINDOWS:
            return _windows_connections(self.pids())
        if LINUX:
            return _linux_connections(self.pids())
        out = subprocess.run(["lsof", "-nP", "-iTCP", "-a", "-g", str(self.proc.pid), "-Fn"],  # noqa: S603, S607
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, check=False).stdout
        return {(_plain(m.group(1)), int(m.group(2))) for m in LSOF_REMOTE.finditer(out)}

    def _signal(self, force: bool) -> None:
        if self.job is not None and self.job.assigned:
            self.job.kill()
            return
        if WINDOWS:
            self.proc.kill()
            return
        sig = getattr(signal, "SIGKILL") if force else signal.SIGTERM  # noqa: B009 - POSIX only
        try:
            getattr(os, "killpg")(self.proc.pid, sig)  # noqa: B009
        except OSError:
            pass
        for pid in self.pids() if LINUX else ():  # each one is in the group or carries this run's marker
            try:
                os.kill(pid, sig)
            except OSError:
                pass

    def _wait(self, seconds: float) -> bool:
        deadline = time.monotonic() + seconds
        while self.pids():
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.03)
        return True

    def stop(self, grace: float = 0.5) -> Tuple[bool, str]:
        """End the tree: wait `grace` seconds for it to exit by itself (its stdin is closed by then), then terminate,
        then kill. Returns (every process is gone, how it ended)."""
        how = "exited after its input closed"
        gone = self._wait(grace)
        if not gone and not WINDOWS:
            how = "ended on a termination signal"
            self._signal(force=False)
            gone = self._wait(1.5)
        if not gone:
            how = "had to be killed"
            self._signal(force=True)
            gone = self._wait(3.0)
        try:
            self.proc.wait(timeout=1.0)
        except subprocess.SubprocessError:
            gone = False
        if self.job is not None:
            self.job.close()
            self.job = None
        return gone, how


class ConnectionWatch:
    """Polls a tree's TCP connections on a thread. `seen` maps each remote end to the phase it was first seen in;
    `unavailable` says why nothing could be observed."""

    def __init__(self, tree: Tree, phase: str = "startup") -> None:
        self.tree, self.phase = tree, phase
        self.seen: Dict[Endpoint, str] = {}
        self.polls = 0
        self.unavailable = ""
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            phase = self.phase
            try:
                found = self.tree.connections()
            except (OSError, subprocess.SubprocessError, ValueError, AttributeError, struct.error) as e:
                self.unavailable = f"not observable on this system ({type(e).__name__})"
                return
            self.polls += 1
            for end in found:
                self.seen.setdefault(end, phase)
            self._stop.wait(0.02 if WINDOWS or LINUX else 0.2)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=6)
