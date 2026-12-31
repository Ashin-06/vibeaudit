"""Small persistent stores: the per-user cache (registry and OSV answers, LLM verdicts, refreshed data files) and
the per-project feedback file. Every write is atomic, every read tolerates a missing or corrupt file."""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ENABLED = os.environ.get("VIBEAUDIT_NO_CACHE", "") not in ("1", "true", "yes")


def cache_dir() -> Path:
    """VIBEAUDIT_CACHE_DIR, else the platform's user cache folder."""
    env = os.environ.get("VIBEAUDIT_CACHE_DIR")
    if env:
        return Path(env)
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "vibeaudit"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "vibeaudit"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "vibeaudit"


MAX_JSON_DEPTH = 500
MAX_JSON_FILE_BYTES = 20 * 1024 * 1024

# control, bidirectional and surrogate characters: in a file name or a line of code they can rewrite a terminal,
# hide text or start a new line of the report
UNPRINTABLE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


def printable(s: str) -> str:
    """One line of plain text, with the characters above shown as escapes."""
    return UNPRINTABLE.sub(lambda m: m.group(0).encode("unicode_escape").decode("ascii"), s)


def _json_too_deep(text: Any, limit: int = MAX_JSON_DEPTH) -> bool:
    if isinstance(text, str):
        if text.count("{") + text.count("[") <= limit:
            return False
        s = text
    elif isinstance(text, (bytes, bytearray)):
        if text.count(b"{") + text.count(b"[") <= limit:
            return False
        try:
            s = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            return False
    else:
        return False
    depth = 0
    in_str = False
    esc = False
    for ch in s:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > limit:
                return True
        elif ch in "}]":
            if depth > 0:
                depth -= 1
    return False


def loads_json(text: Any) -> Any:
    """json.loads for untrusted text: nesting too deep for the parser (a RecursionError) is reported as the
    ValueError every caller already handles, instead of crashing the scan, the LSP or the MCP server."""
    if _json_too_deep(text):
        raise ValueError("JSON nested too deeply")
    try:
        return json.loads(text)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


def loads_toml(text: str) -> Any:
    """tomllib.loads with the same guarantee as loads_json (TOMLDecodeError is a ValueError too)."""
    import tomllib

    try:
        return tomllib.loads(text)
    except RecursionError:
        raise ValueError("TOML nested too deeply") from None


LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def validate_http_url(url: str, *, allow_local_http: bool = False) -> str:
    """Require an https:// URL (or http:// on loopback only when allow_local_http=True) without userinfo or control chars."""
    import urllib.parse

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")
    stripped = url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        raise ValueError("URL contains control characters")
    parts = urllib.parse.urlsplit(stripped)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if parts.username is not None or parts.password is not None:
        raise ValueError("URL must not contain embedded credentials")
    if not host:
        raise ValueError(f"URL {url!r} has no host")
    if scheme == "https":
        return stripped
    if allow_local_http and scheme == "http" and host in LOCAL_HOSTS:
        return stripped
    allowed = "https:// (or http:// on localhost)" if allow_local_http else "https://"
    raise ValueError(f"unsafe URL scheme {parts.scheme!r}; only {allowed} is allowed")


def same_origin(url_a: str, url_b: str) -> bool:
    """True when `url_a` and `url_b` share scheme, hostname, and effective port."""
    import urllib.parse

    a = urllib.parse.urlsplit(url_a.strip())
    b = urllib.parse.urlsplit(url_b.strip())
    sa, sb = a.scheme.lower(), b.scheme.lower()
    ha, hb = (a.hostname or "").lower(), (b.hostname or "").lower()
    if not sa or sa != sb or not ha or ha != hb:
        return False
    default_port = 443 if sa == "https" else 80 if sa == "http" else None
    pa = a.port if a.port is not None else default_port
    pb = b.port if b.port is not None else default_port
    return pa == pb


class NoRedirectHandler:  # instantiated only via open_no_redirect / urllib
    """Reject HTTP 3xx redirects so credentials never cross origins or bypass host validation."""

    @staticmethod
    def _build_base() -> type:
        import urllib.request

        class _Handler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
                return None

        return _Handler


def resolve_safe_ips(host: str, port: int, *, allow_private: bool = False) -> list[str]:
    """Resolve `host` once and return validated TCP IP strings, rejecting private/loopback targets unless allowed."""
    import ipaddress
    import socket
    import urllib.error

    h = host.strip().lower().rstrip(".")
    if not h:
        raise urllib.error.URLError("unsafe destination: empty host")
    if not allow_private and (h in LOCAL_HOSTS or h.endswith(".localhost")):
        raise urllib.error.URLError("unsafe destination: loopback host")
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        addr = None
    if addr is not None:
        if not allow_private and _is_blocked_ip(addr):
            raise urllib.error.URLError("unsafe destination: private or loopback IP")
        return [str(addr)]
    try:
        infos = socket.getaddrinfo(h, port, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise urllib.error.URLError(f"cannot resolve host {h}: {exc}") from None
    if not infos:
        raise urllib.error.URLError(f"cannot resolve host {h}")
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        try:
            parsed = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if not allow_private and _is_blocked_ip(parsed):
            raise urllib.error.URLError("unsafe destination: private or loopback IP")
        if raw_ip not in seen:
            seen.add(raw_ip)
            ips.append(raw_ip)
    if not ips:
        raise urllib.error.URLError(f"cannot resolve valid IP for host {h}")
    return ips


def _build_pinned_https_handler(allow_private: bool = False) -> Any:
    """Build an HTTPSHandler that resolves DNS once, checks all IPs, and connects directly to a pinned IP."""
    import http.client
    import socket
    import ssl
    import urllib.request

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            orig_host = self.host
            ips = resolve_safe_ips(orig_host, self.port, allow_private=allow_private)
            last_err: Optional[OSError] = None
            raw_sock = None
            for ip in ips:
                try:
                    src_addr = getattr(self, "source_address", None)
                    raw_sock = socket.create_connection((ip, self.port), self.timeout, src_addr)
                    break
                except OSError as exc:
                    last_err = exc
            if raw_sock is None:
                raise last_err or OSError(f"cannot connect to {orig_host}:{self.port}")
            ssl_ctx = getattr(self, "_context", None)
            ctx = ssl_ctx if ssl_ctx is not None else ssl.create_default_context()
            try:
                self.sock = ctx.wrap_socket(raw_sock, server_hostname=orig_host)
            except Exception:
                raw_sock.close()
                raise

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: Any) -> Any:
            return self.do_open(_PinnedHTTPSConnection, req, context=getattr(self, "_context", None))

    return _PinnedHTTPSHandler()


def _build_reject_http_handler() -> Any:
    """Reject plain http:// requests and redirects inside HTTPS-only openers."""
    import urllib.error
    import urllib.request

    class _RejectHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: Any) -> Any:
            raise urllib.error.URLError("unsafe destination: non-https scheme")

    return _RejectHTTPHandler()


def open_no_redirect(req: Any, timeout: float = 30.0, *, allow_private: bool = True) -> Any:
    """Execute `urllib.request.Request` with automatic redirects disabled and optional public-IP DNS pinning."""
    import urllib.request

    handlers: list[Any] = [NoRedirectHandler._build_base()()]
    if not allow_private:
        validate_http_url(req.full_url, allow_local_http=False)
        handlers.append(_build_reject_http_handler())
        handlers.append(_build_pinned_https_handler(allow_private=False))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(req, timeout=timeout)


_SENSITIVE_REDIRECT_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-goog-api-key",
    "apikey",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-github-token",
})


def _is_blocked_ip(addr: Any) -> bool:
    """True for loopback, private, link-local, multicast, reserved, or unspecified IP addresses."""
    mapped = getattr(addr, "ipv4_mapped", None) or addr
    return (
        mapped.is_private
        or mapped.is_loopback
        or mapped.is_link_local
        or mapped.is_multicast
        or mapped.is_reserved
        or mapped.is_unspecified
    )


def _is_blocked_redirect_host(host: str) -> bool:
    """True for loopback, private, link-local, metadata, multicast, reserved, or unspecified redirect targets."""
    import ipaddress
    import socket

    h = host.strip().lower().rstrip(".")
    if not h or h in LOCAL_HOSTS or h.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(h)
        return _is_blocked_ip(addr)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        try:
            if _is_blocked_ip(ipaddress.ip_address(raw_ip)):
                return True
        except ValueError:
            continue
    return False


class SafeHttpsRedirectHandler:
    """Allow bounded HTTPS-only redirects while stripping sensitive headers on cross-origin hops."""

    @staticmethod
    def _build_base(max_redirects: int = 5) -> type:
        import urllib.error
        import urllib.parse
        import urllib.request

        class _Handler(urllib.request.HTTPRedirectHandler):
            max_redirections = max_redirects

            def redirect_request(
                self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
            ) -> Any:
                try:
                    validate_http_url(newurl, allow_local_http=False)
                except ValueError as exc:
                    raise urllib.error.URLError(f"unsafe redirect destination: {exc}") from None
                dest_host = (urllib.parse.urlsplit(newurl).hostname or "").lower()
                if _is_blocked_redirect_host(dest_host):
                    raise urllib.error.URLError("unsafe redirect destination: private or loopback host")
                new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
                if new_req is not None and not same_origin(req.full_url, newurl):
                    new_req.headers = {
                        k: v for k, v in new_req.headers.items() if k.lower() not in _SENSITIVE_REDIRECT_HEADERS
                    }
                    new_req.unredirected_hdrs = {
                        k: v for k, v in new_req.unredirected_hdrs.items()
                        if k.lower() not in _SENSITIVE_REDIRECT_HEADERS
                    }
                return new_req

        return _Handler


def open_safe_https(req: Any, timeout: float = 30.0, max_redirects: int = 5) -> Any:
    """Execute `urllib.request.Request` allowing only bounded IP-pinned HTTPS redirects without cross-origin secrets."""
    import urllib.request

    validate_http_url(req.full_url, allow_local_http=False)
    opener = urllib.request.build_opener(
        _build_reject_http_handler(),
        _build_pinned_https_handler(allow_private=False),
        SafeHttpsRedirectHandler._build_base(max_redirects=max_redirects)(),
    )
    return opener.open(req, timeout=timeout)


def _is_symlink_path(path: Path) -> bool:
    """True when `path` exists and `lstat` shows a POSIX symlink or Windows reparse point."""
    try:
        return _is_reparse_or_symlink(os.lstat(path))
    except OSError:
        return False


def read_json(path: Path, max_bytes: Optional[int] = MAX_JSON_FILE_BYTES, *, reject_symlink: bool = False) -> Any:
    cap = MAX_JSON_FILE_BYTES if max_bytes is None else max_bytes
    for attempt in range(3):
        try:
            if reject_symlink and _is_symlink_path(path):
                return None
            with open(path, "rb") as fh:
                st = os.fstat(fh.fileno())
                if not stat.S_ISREG(st.st_mode):
                    return None
                if st.st_size > cap:
                    return None
                raw = fh.read(cap + 1)
                if len(raw) > cap:
                    return None
            return loads_json(raw.decode("utf-8"))
        except PermissionError:
            if attempt == 2:
                return None
            time.sleep(0.01 * (attempt + 1))
        except (OSError, ValueError):
            return None
    return None


def read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    """Read `path` up to `max_bytes`, failing before allocating if the file size or content exceeds the cap."""
    with open(path, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        if st.st_size > max_bytes:
            raise ValueError("file exceeds size limit")
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("file exceeds size limit")
    return raw


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of `path` in fixed 64 KB chunks without reading the full file into memory."""
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("not a regular file")
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _create_atomic_temp(path: Path, data: bytes, respect_umask: bool) -> str:
    """Create and write a unique temporary sibling file (0600 by default, or umask-native when requested)."""
    if respect_umask:
        import uuid

        for _ in range(16):
            tmp = str(path.parent / f"{path.name}.{uuid.uuid4().hex[:16]}.tmp")
            try:
                with open(tmp, "xb") as raw_fh:
                    dup_fd = os.dup(raw_fh.fileno())
            except FileExistsError:
                continue
            except BaseException:
                if os.path.exists(tmp):
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                raise
            try:
                with os.fdopen(dup_fd, "wb") as fh:
                    fh.write(data)
            except BaseException:
                if os.path.exists(tmp):
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                raise
            return tmp
        raise OSError("could not create unique temporary file")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return tmp


def write_atomic(path: Path, data: bytes, *, respect_umask: bool = False) -> bool:
    """Write via a temporary file and rename, so readers never see half a file. False if it failed."""
    tmp = ""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = _create_atomic_temp(path, data, respect_umask)
        try:
            st = os.lstat(path)
            if not _is_reparse_or_symlink(st) and stat.S_ISREG(st.st_mode):
                os.chmod(tmp, stat.S_IMODE(st.st_mode))  # keep the replaced file's permissions
        except OSError:
            pass
        for attempt in range(3):
            try:
                os.replace(tmp, path)
                tmp = ""
                break
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.01 * (attempt + 1))
        return True
    except OSError:
        return False
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_json(path: Path, obj: Any) -> bool:
    return write_atomic(path, json.dumps(obj, indent=1, sort_keys=True).encode("utf-8"))


_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_CONFINED_PRE_IO_HOOK: Optional[Callable[[str, Path], None]] = None


def _is_reparse_or_symlink(st: os.stat_result) -> bool:
    """True when `lstat` shows a POSIX symlink or Windows reparse point (symlink/junction)."""
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _supports_dir_fd_confinement() -> bool:
    """True on POSIX platforms where O_DIRECTORY, O_NOFOLLOW, openat, renameat, and unlinkat support dir_fd."""
    sfd: Any = getattr(os, "supports_dir_fd", set())
    has_rename = os.replace in sfd or os.rename in sfd
    return bool(getattr(os, "O_DIRECTORY", 0) and getattr(os, "O_NOFOLLOW", 0) and has_rename and {os.open, os.unlink} <= sfd)


_WIN_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


def _validate_rel_parts(rel: Path, *, windows: Optional[bool] = None) -> Tuple[str, ...]:
    """Validate that `rel` is a clean relative path without traversal, drive letters, or NUL bytes."""
    is_win = (os.name == "nt") if windows is None else windows
    raw = str(rel)
    if not raw or "\x00" in raw or rel.is_absolute() or (is_win and ":" in raw):
        raise PermissionError("outside_root")
    parts = rel.parts
    if not parts or any(p in ("", ".", "..") or ":" in p for p in parts):
        raise PermissionError("outside_root")
    if is_win:
        for p in parts:
            stem = p.split(".", 1)[0].rstrip(" .").upper()
            if stem in _WIN_RESERVED_NAMES:
                raise PermissionError("outside_root")
    return parts


def open_confined_dir(root: Path, dir_parts: Sequence[str]) -> int:
    """Open `root / dir_parts` component by component using O_DIRECTORY|O_NOFOLLOW dir descriptors (POSIX)."""
    import errno

    root_res = root.resolve(strict=True)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofol = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    cur_fd = os.open(root_res, os.O_RDONLY | o_dir | o_cloexec)
    try:
        for part in dir_parts:
            try:
                nxt_fd = os.open(part, os.O_RDONLY | o_dir | o_nofol | o_cloexec, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1)):
                    raise PermissionError("symlink") from None
                raise
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except BaseException:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def _pin_parent_chain_win(root_res: Path, dir_parts: Sequence[str]) -> List[Tuple[Path, int, int]]:
    """Validate and record `(path, st_dev, st_ino)` for `root_res` and every parent component without following links."""
    pinned: List[Tuple[Path, int, int]] = []
    cur = root_res
    rst = os.lstat(cur)
    if _is_reparse_or_symlink(rst) or not stat.S_ISDIR(rst.st_mode):
        raise PermissionError("symlink")
    pinned.append((cur, rst.st_dev, rst.st_ino))
    for part in dir_parts:
        cur = cur / part
        lst = os.lstat(cur)
        if _is_reparse_or_symlink(lst):
            raise PermissionError("symlink")
        if not stat.S_ISDIR(lst.st_mode):
            raise NotADirectoryError(str(cur))
        try:
            if not cur.resolve(strict=True).is_relative_to(root_res):
                raise PermissionError("outside_root")
        except (OSError, RuntimeError, ValueError):
            raise PermissionError("outside_root") from None
        pinned.append((cur, lst.st_dev, lst.st_ino))
    return pinned


def _verify_parent_chain_win(root_res: Path, pinned: Sequence[Tuple[Path, int, int]]) -> None:
    """Re-verify every pinned parent component kept its inode, is still a real directory, and stayed inside `root_res`."""
    for dpath, exp_dev, exp_ino in pinned:
        try:
            lst = os.lstat(dpath)
        except OSError:
            raise PermissionError("parent_swapped") from None
        if _is_reparse_or_symlink(lst) or not stat.S_ISDIR(lst.st_mode):
            raise PermissionError("parent_swapped")
        if exp_ino and (lst.st_dev, lst.st_ino) != (exp_dev, exp_ino):
            raise PermissionError("parent_swapped")
        try:
            if not dpath.resolve(strict=True).is_relative_to(root_res):
                raise PermissionError("outside_root")
        except (OSError, RuntimeError, ValueError):
            raise PermissionError("outside_root") from None


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes:
    fst = os.fstat(fd)
    if not stat.S_ISREG(fst.st_mode):
        raise PermissionError("symlink")
    if fst.st_size > max_bytes:
        raise ValueError("file_too_large")
    chunks: List[bytes] = []
    total = 0
    while total <= max_bytes:
        chunk = os.read(fd, min(65536, max_bytes - total + 1))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise ValueError("file_too_large")
    return b"".join(chunks)


def read_confined_bytes(root: Path, rel: Path, max_bytes: int) -> bytes:
    """Read `root / rel` safely without following symlinks/reparse points in any path component or parent swap races."""
    parts = _validate_rel_parts(rel)
    root_res = root.resolve(strict=True)
    parent_parts, leaf = parts[:-1], parts[-1]
    o_bin = getattr(os, "O_BINARY", 0)
    o_nofol = getattr(os, "O_NOFOLLOW", 0)
    o_clo = getattr(os, "O_CLOEXEC", 0)

    if _supports_dir_fd_confinement():
        import errno

        dir_fd = open_confined_dir(root_res, parent_parts)
        try:
            if _CONFINED_PRE_IO_HOOK is not None:
                _CONFINED_PRE_IO_HOOK("read", root_res / rel)
            try:
                fd = os.open(leaf, os.O_RDONLY | o_nofol | o_clo, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1)):
                    raise PermissionError("symlink") from None
                raise
            try:
                return _read_bounded_fd(fd, max_bytes)
            finally:
                os.close(fd)
        finally:
            os.close(dir_fd)

    pinned = _pin_parent_chain_win(root_res, parent_parts)
    if _CONFINED_PRE_IO_HOOK is not None:
        _CONFINED_PRE_IO_HOOK("read", root_res / rel)
    _verify_parent_chain_win(root_res, pinned)
    parent_dir = pinned[-1][0]
    target = parent_dir / leaf
    lst = os.lstat(target)
    if _is_reparse_or_symlink(lst) or not stat.S_ISREG(lst.st_mode):
        raise PermissionError("symlink")
    try:
        if not target.resolve(strict=True).is_relative_to(root_res):
            raise PermissionError("outside_root")
    except (OSError, RuntimeError, ValueError):
        raise PermissionError("outside_root") from None
    fd = os.open(target, os.O_RDONLY | o_nofol | o_bin | o_clo)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise PermissionError("symlink")
        if lst.st_ino and (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            raise PermissionError("parent_swapped")
        _verify_parent_chain_win(root_res, pinned)
        return _read_bounded_fd(fd, max_bytes)
    finally:
        os.close(fd)


def verify_confined_path(root: Path, rel: Path, *, must_be_file: bool = True) -> Path:
    """Validate every path component from `root` to `rel` without following symlinks or junctions."""
    parts = _validate_rel_parts(rel)
    root_res = root.resolve(strict=True)
    parent_parts, leaf = parts[:-1], parts[-1]
    if _supports_dir_fd_confinement() and must_be_file:
        import errno

        dir_fd = open_confined_dir(root_res, parent_parts)
        o_nofol = getattr(os, "O_NOFOLLOW", 0)
        o_clo = getattr(os, "O_CLOEXEC", 0)
        try:
            try:
                fd = os.open(leaf, os.O_RDONLY | o_nofol | o_clo, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1)):
                    raise PermissionError("symlink") from None
                raise
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise PermissionError("symlink")
            finally:
                os.close(fd)
        finally:
            os.close(dir_fd)
        return (root_res / rel).resolve(strict=True)

    cur = root_res
    rst = os.lstat(cur)
    if _is_reparse_or_symlink(rst) or not stat.S_ISDIR(rst.st_mode):
        raise PermissionError("symlink")
    for part in parent_parts:
        cur = cur / part
        try:
            lst = os.lstat(cur)
        except FileNotFoundError:
            if must_be_file:
                raise
            break
        if _is_reparse_or_symlink(lst):
            raise PermissionError("symlink")
        if not stat.S_ISDIR(lst.st_mode):
            raise NotADirectoryError(str(cur))
        try:
            if not cur.resolve(strict=True).is_relative_to(root_res):
                raise PermissionError("outside_root")
        except (OSError, RuntimeError, ValueError):
            raise PermissionError("outside_root") from None
    target = root_res / rel
    try:
        tlst = os.lstat(target)
    except FileNotFoundError:
        if must_be_file:
            raise
        return root_res / rel
    if _is_reparse_or_symlink(tlst) or not stat.S_ISREG(tlst.st_mode):
        raise PermissionError("symlink")
    try:
        resolved = target.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        raise PermissionError("outside_root") from None
    if not resolved.is_relative_to(root_res):
        raise PermissionError("outside_root")
    return resolved


def _inspect_existing_fd(
    cur_fd: int,
    orig_lst: Optional[os.stat_result],
    expected_before: Optional[bytes],
) -> Tuple[Optional[int], str]:
    try:
        fst = os.fstat(cur_fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "symlink" if orig_lst is None else "parent_swapped"
        if orig_lst is not None and orig_lst.st_ino and (fst.st_dev, fst.st_ino) != (orig_lst.st_dev, orig_lst.st_ino):
            return None, "parent_swapped"
        if expected_before is not None:
            cur_bytes = _read_bounded_fd(cur_fd, max(len(expected_before) + 1024, 20 * 1024 * 1024))
            if cur_bytes != expected_before:
                return None, "modified_concurrently"
        return stat.S_IMODE(fst.st_mode), "ok"
    except (OSError, ValueError):
        return None, "io_error"
    finally:
        os.close(cur_fd)


def _check_win_target(root_res: Path, target: Path, prev: Optional[os.stat_result]) -> Optional[str]:
    try:
        lst2: Optional[os.stat_result] = os.lstat(target)
    except FileNotFoundError:
        lst2 = None
    if lst2 is not None:
        if _is_reparse_or_symlink(lst2) or not stat.S_ISREG(lst2.st_mode):
            return "symlink"
        if prev is not None and prev.st_ino and (lst2.st_dev, lst2.st_ino) != (prev.st_dev, prev.st_ino):
            return "parent_swapped"
        if not target.resolve(strict=True).is_relative_to(root_res):
            return "outside_root"
    elif prev is not None:
        return "parent_swapped"
    return None


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        written += os.write(fd, view[written:])


def write_atomic_confined(
    root: Path,
    rel: Path,
    data: bytes,
    expected_before: Optional[bytes] = None,
) -> Tuple[bool, str]:
    """Atomically overwrite `root / rel` using parent-pinned descriptors/verification to block TOCTOU swaps.

    Returns `(True, "ok")` or `(False, reason)` where `reason` is one of
    `outside_root`, `symlink`, `parent_swapped`, `modified_concurrently`, `io_error`.
    """
    try:
        parts = _validate_rel_parts(rel)
        root_res = root.resolve(strict=True)
    except PermissionError as exc:
        return False, str(exc) or "outside_root"
    except OSError:
        return False, "io_error"

    parent_parts, leaf = parts[:-1], parts[-1]
    o_bin = getattr(os, "O_BINARY", 0)
    o_nofol = getattr(os, "O_NOFOLLOW", 0)
    o_clo = getattr(os, "O_CLOEXEC", 0)

    if _supports_dir_fd_confinement():
        import errno

        try:
            dir_fd = open_confined_dir(root_res, parent_parts)
        except PermissionError as exc:
            return False, str(exc) or "symlink"
        except OSError:
            return False, "io_error"

        tmp_name = f".{leaf}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        tmp_created = False
        try:
            orig_mode: Optional[int] = None
            try:
                cur_fd: Optional[int] = os.open(leaf, os.O_RDONLY | o_nofol | o_clo, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1)):
                    return False, "symlink"
                if exc.errno == errno.ENOENT and expected_before is None:
                    cur_fd = None
                else:
                    return False, "io_error"
            if cur_fd is not None:
                orig_mode, err = _inspect_existing_fd(cur_fd, None, expected_before)
                if err != "ok":
                    return False, err

            try:
                tmp_fd = os.open(
                    tmp_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofol | o_clo,
                    0o600,
                    dir_fd=dir_fd,
                )
                tmp_created = True
            except OSError:
                return False, "io_error"

            try:
                _write_all_fd(tmp_fd, data)
                try:
                    os.fsync(tmp_fd)
                except OSError:
                    pass
                fchmod = getattr(os, "fchmod", None)
                if orig_mode is not None and callable(fchmod):
                    try:
                        fchmod(tmp_fd, orig_mode)
                    except OSError:
                        pass
            finally:
                os.close(tmp_fd)

            if _CONFINED_PRE_IO_HOOK is not None:
                _CONFINED_PRE_IO_HOOK("write", root_res / rel)

            os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            tmp_created = False
            return True, "ok"
        except PermissionError as exc:
            return False, str(exc) or "parent_swapped"
        except OSError:
            return False, "io_error"
        finally:
            if tmp_created:
                try:
                    os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    pass
            os.close(dir_fd)

    # Windows / non-dir_fd fallback: component pinning + post-write pre-replace invariant checks.
    try:
        pinned = _pin_parent_chain_win(root_res, parent_parts)
    except PermissionError as exc:
        return False, str(exc) or "symlink"
    except OSError:
        return False, "io_error"

    parent_dir = pinned[-1][0]
    target = parent_dir / leaf
    try:
        lst = os.lstat(target)
    except FileNotFoundError:
        if expected_before is not None:
            return False, "io_error"
        lst = None
    except OSError:
        return False, "io_error"
    if lst is not None:
        if _is_reparse_or_symlink(lst) or not stat.S_ISREG(lst.st_mode):
            return False, "symlink"
        try:
            if not target.resolve(strict=True).is_relative_to(root_res):
                return False, "outside_root"
        except (OSError, RuntimeError, ValueError):
            return False, "outside_root"

    orig_mode = stat.S_IMODE(lst.st_mode) if lst is not None else None
    if lst is not None:
        try:
            cur_fd = os.open(target, os.O_RDONLY | o_nofol | o_bin | o_clo)
        except OSError:
            return False, "io_error"
        orig_mode, err = _inspect_existing_fd(cur_fd, lst, expected_before)
        if err != "ok":
            return False, err

    tmp_path = parent_dir / f".{leaf}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    tmp_created = False
    try:
        tmp_fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofol | o_bin | o_clo, 0o600)
        tmp_created = True
        try:
            _write_all_fd(tmp_fd, data)
        finally:
            os.close(tmp_fd)
        if orig_mode is not None:
            try:
                os.chmod(tmp_path, orig_mode)
            except OSError:
                pass

        if _CONFINED_PRE_IO_HOOK is not None:
            _CONFINED_PRE_IO_HOOK("write", root_res / rel)

        _verify_parent_chain_win(root_res, pinned)
        post_err = _check_win_target(root_res, target, lst)
        if post_err is not None:
            return False, post_err

        for attempt in range(3):
            try:
                os.replace(tmp_path, target)
                tmp_created = False
                break
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.01 * (attempt + 1))
        return True, "ok"
    except PermissionError as exc:
        reason = str(exc) or "parent_swapped"
        return False, reason if reason in ("symlink", "parent_swapped", "outside_root") else "io_error"
    except OSError:
        return False, "io_error"
    finally:
        if tmp_created:
            try:
                _verify_parent_chain_win(root_res, pinned)
                if tmp_path.exists() and not _is_reparse_or_symlink(os.lstat(tmp_path)):
                    os.unlink(tmp_path)
            except OSError:
                pass


class TimedCache:
    """A JSON dict of key -> [timestamp, value] in the user cache, loaded on first use and saved by `save()`.

    Thread-safe: dependency lookups run in a thread pool. Between processes the last writer wins; it is a
    cache, so a lost entry only costs one more network request."""

    instances: List["TimedCache"] = []

    def __init__(self, name: str, ttl: float):
        self.name, self.ttl = name, ttl
        self._data: Optional[Dict[str, list]] = None
        self._dirty = False
        self._lock = threading.Lock()
        TimedCache.instances.append(self)

    def reset(self) -> None:
        """Forget what was loaded (tests, and a long-lived process that switches cache folders)."""
        with self._lock:
            self._data, self._dirty = None, False

    def _loaded(self) -> Dict[str, list]:
        """The entries; the caller holds the lock."""
        if self._data is None:
            raw = read_json(cache_dir() / self.name, reject_symlink=True) if ENABLED else None
            # a hand-edited or corrupt file may hold anything: keep only [number, value] entries
            self._data = {k: v for k, v in raw.items() if isinstance(v, list) and len(v) == 2 and isinstance(v[0], (int, float))
                          and not isinstance(v[0], bool)} if isinstance(raw, dict) else {}
        return self._data

    def get(self, key: str, ttl: Optional[float] = None) -> Any:
        if not ENABLED:
            return None
        with self._lock:
            hit = self._loaded().get(key)
        if hit is None or not isinstance(hit[0], (int, float)) or time.time() - hit[0] > (self.ttl if ttl is None else ttl):
            return None
        return hit[1]

    def put(self, key: str, value: Any) -> None:
        if ENABLED:
            with self._lock:
                self._loaded()[key] = [time.time(), value]
                self._dirty = True

    def save(self) -> None:
        if not ENABLED:
            return
        with self._lock:  # snapshot, write and clear the flag as one step, so no put is lost or half-written
            if not self._dirty or self._data is None:
                return
            now = time.time()
            keep = {k: v for k, v in self._data.items() if now - v[0] <= self.ttl}  # drop expired entries
            if write_json(cache_dir() / self.name, keep):
                self._dirty = False


# --------------------------------------------------------------------------- hardened git execution
_GIT_STRIP_ENV = (
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_SYSTEM",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_SSH_VARIANT",
    "GIT_PROXY_COMMAND",
    "GIT_PAGER",
    "PAGER",
    "GIT_CONFIG",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
)

_GIT_HARDEN_CONFIG = (
    "core.fsmonitor=false",
    f"core.hooksPath={os.devnull}",
    "core.sshCommand=false",
    "core.pager=cat",
    "core.editor=false",
    "core.askPass=",
    "core.alternateRefsCommand=",
    "core.symlinks=false",
    "diff.external=",
    "diff.mnemonicPrefix=false",
    "credential.helper=",
    "protocol.ext.allow=never",
    "filter.lfs.process=",
    "filter.lfs.smudge=",
    "filter.lfs.clean=",
    "gpg.program=false",
    "gpg.ssh.program=false",
    "gpg.x509.program=false",
    *(("core.autocrlf=input",) if os.name == "nt" else ()),
)


def git_safe_env(*, allow_global_config: bool = False, extra_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Environment for `git` invocations on untrusted repositories with external hooks/config isolated."""
    env = dict(os.environ)
    for key in _GIT_STRIP_ENV:
        env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    if not allow_global_config:
        env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ALLOW_PROTOCOL"] = ""
    env["GIT_ASKPASS"] = ""
    env["SSH_ASKPASS"] = ""
    if extra_env:
        env.update(extra_env)
    return env


def _build_git_argv(args: Sequence[str], *, repo: Optional[Path] = None, quote_path: bool = False) -> List[str]:
    """Construct an isolated `git` argv with `-c` hardening and subcommand external-helper guards."""
    argv: List[str] = ["git"]
    for cfg in _GIT_HARDEN_CONFIG:
        argv.extend(["-c", cfg])
    if not quote_path:
        argv.extend(["-c", "core.quotePath=false"])
    if repo is not None:
        argv.extend(["-C", str(repo)])
    arg_list = list(args)
    if arg_list:
        subcmd = arg_list[0]
        extra_flags: List[str] = []
        if subcmd in ("diff", "log") and "--no-ext-diff" not in arg_list:
            extra_flags.append("--no-ext-diff")
        if subcmd in ("diff", "log", "show") and "--no-textconv" not in arg_list:
            extra_flags.append("--no-textconv")
        if extra_flags:
            arg_list = [subcmd, *extra_flags, *arg_list[1:]]
    argv.extend(arg_list)
    return argv


def run_git(
    args: Sequence[str],
    *,
    repo: Optional[Path] = None,
    timeout: float = 60.0,
    text: bool = False,
    check: bool = False,
    allow_global_config: bool = False,
    quote_path: bool = False,
    extra_env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess[Any]:
    """Run a `git` command with isolated config/env and disabled hooks, fsmonitor, ext-diff, and textconv."""
    argv = _build_git_argv(args, repo=repo, quote_path=quote_path)
    env = git_safe_env(allow_global_config=allow_global_config, extra_env=extra_env)
    return subprocess.run(  # noqa: S603 - hardcoded hardened git wrapper
        argv,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        env=env,
        timeout=timeout,
        text=text,
        check=check,
    )


def popen_git(
    args: Sequence[str],
    *,
    repo: Optional[Path] = None,
    stdout: Any = subprocess.PIPE,
    stderr: Any = subprocess.PIPE,
    stdin: Any = subprocess.DEVNULL,
    quote_path: bool = False,
    extra_env: Optional[Dict[str, str]] = None,
) -> subprocess.Popen[bytes]:
    """Start a streaming `git` process with isolated config/env and disabled hooks/fsmonitor/helpers."""
    argv = _build_git_argv(args, repo=repo, quote_path=quote_path)
    env = git_safe_env(allow_global_config=False, extra_env=extra_env)
    return subprocess.Popen(  # noqa: S603 - hardcoded hardened git wrapper
        argv,
        stdout=stdout,
        stderr=stderr,
        stdin=stdin,
        env=env,
    )
