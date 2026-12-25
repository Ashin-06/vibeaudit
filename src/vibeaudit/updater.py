"""Data files that age (popular-package lists, retired model ids, the threat feed) and `vibeaudit update`, which
refreshes them from the vibeaudit repository into the user cache. A refreshed file is used only if it passes
validation (the threat feed: its signature, see feed.py); otherwise the copy shipped with the package is used.

The feed has two channels on the threat-feed branch: canary (signed daily from main) and stable (the same signed
bytes, copied there after some clean days by .github/workflows/feed-promote.yml). The client takes data only,
never code: a feed is JSON that must verify against the shipped public key before it is written. See
docs/SELF_UPDATE.md."""
from __future__ import annotations

import gzip
import io
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from importlib import resources
from typing import Callable, Dict, List, Optional

from .store import cache_dir, open_no_redirect, read_bounded_bytes, validate_http_url, write_atomic, write_json

DATA_URL = os.environ.get("VIBEAUDIT_DATA_URL", "https://raw.githubusercontent.com/Ashin-06/vibeaudit/main/src/vibeaudit/data/")
FEED_BASE = "https://raw.githubusercontent.com/Ashin-06/vibeaudit/threat-feed/"
PREVIOUS = "threat_feed.prev.json"  # the feed that was installed before the current one, for --rollback
SCAN_REFRESH_SECONDS = 24 * 3600


def feed_url(channel: str) -> str:
    """VIBEAUDIT_FEED_URL overrides the location (one URL, any channel), for mirrors and tests."""
    return os.environ.get("VIBEAUDIT_FEED_URL") or f"{FEED_BASE}{channel}/threat_feed.json"
REPO_URL = "git+https://github.com/Ashin-06/vibeaudit.git"
MAX_BYTES = 10_000_000
MAX_UNCOMPRESSED_TOP = 25 * 1024 * 1024
PACKAGE_NAME = re.compile(r"(?i)[@a-z0-9][\w.@/-]{0,213}")
MODEL_ID = re.compile(r"(?i)[a-z0-9][a-z0-9.@:_-]{1,80}\*?")


def _names(data: bytes) -> List[str]:
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        raw = gz.read(MAX_UNCOMPRESSED_TOP + 1)
    if len(raw) > MAX_UNCOMPRESSED_TOP:
        raise ValueError("decompressed package list exceeds size limit")
    return raw.decode("utf-8").split()


def _valid_top(data: bytes) -> bool:
    try:
        names = _names(data)
    except (OSError, EOFError, ValueError):
        return False
    # a few real packages have odd names (npm has one called "-"), so require 99%, not every name
    return len(names) >= 1000 and sum(1 for n in names if PACKAGE_NAME.fullmatch(n)) >= 0.99 * len(names)


def model_ids(data: bytes) -> List[str]:
    return [ln.strip() for ln in data.decode("utf-8", "replace").splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def _valid_models(data: bytes) -> bool:
    ids = model_ids(data)
    return len(ids) >= 5 and all(MODEL_ID.fullmatch(i) for i in ids)


FILES: Dict[str, Callable[[bytes], bool]] = {
    "pypi_top.txt.gz": _valid_top,
    "npm_top.txt.gz": _valid_top,
    "retired_models.txt": _valid_models,
}


def data_bytes(name: str) -> bytes:
    """The refreshed copy of a data file when there is a valid one, else the packaged copy."""
    path = cache_dir() / "data" / name
    if path.is_file():  # only after `vibeaudit update`
        try:
            data = read_bounded_bytes(path, MAX_BYTES)
            if FILES[name](data):
                return data
        except (OSError, ValueError):
            pass  # an unreadable or oversized refreshed copy falls back to the shipped one below
    return resources.files("vibeaudit").joinpath("data", name).read_bytes()


def _download(url: str) -> bytes:
    headers = {"User-Agent": "vibeaudit-update"}
    try:
        url = validate_http_url(url)
    except ValueError as e:
        raise ValueError(str(e)) from None
    parts = urllib.parse.urlsplit(url)
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and parts.scheme.lower() == "https" and (parts.hostname or "").lower() == "raw.githubusercontent.com":
        headers["Authorization"] = f"token {token}"  # strict host check + no-redirect below protect token
    with open_no_redirect(urllib.request.Request(url, headers=headers), timeout=30, allow_private=False) as resp:  # noqa: S310 - scheme validated above
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("file is too large")
    return data


def forget_loaded_data() -> None:
    """Drop what was built from the data files, so a long-lived process (the MCP server) uses fresh copies."""
    from . import aiscan, bundle, deps, feed

    feed.forget()
    aiscan._RETIRED.clear()
    deps._POPULAR.clear()
    bundle._LOADED.clear()


def update_data(log: Callable[[str], None], fetch: Callable[[str], bytes] = _download) -> int:
    """Refresh every data file. Returns the number of files that could not be refreshed."""
    failed = 0
    for name, valid in FILES.items():
        try:
            data = fetch(DATA_URL + name)
        except (urllib.error.URLError, OSError, ValueError) as e:
            log(f"{name}: download failed ({e}); keeping the current copy")
            failed += 1
            continue
        if not valid(data):
            log(f"{name}: downloaded file failed validation; keeping the current copy")
            failed += 1
        elif not write_atomic(cache_dir() / "data" / name, data):
            log(f"{name}: could not write to {cache_dir() / 'data'}")
            failed += 1
        else:
            count = len(_names(data)) if name.endswith(".gz") else len(model_ids(data))
            log(f"{name}: updated ({count} entries)")
    failed += _update_feed(log, fetch)
    forget_loaded_data()
    return failed


def _update_feed(log: Callable[[str], None], fetch: Callable[[str], bytes]) -> int:
    """Install the signed threat feed if it verifies, has not expired and is not older than the installed one.
    The installed copy is kept as the previous feed for `vibeaudit update --rollback`. Nothing changes while frozen."""
    from . import feed

    if feed.public_key() is None:
        log(f"{feed.FEED}: this build has no feed key; using the threat data shipped with vibeaudit")
        return 0
    st = feed.state()
    if st["frozen"]:
        log(f"{feed.FEED}: frozen (vibeaudit update --unfreeze to take updates again); keeping the current copy")
        return 0
    try:
        raw = fetch(feed_url(st["channel"]))
    except (urllib.error.URLError, OSError, ValueError) as e:
        log(f"{feed.FEED}: download failed ({e}); keeping the current copy")
        return 1
    try:
        doc = feed.validate_install(raw, allow_older=st["installed_channel"] not in (None, st["channel"]))
    except feed.FeedError as e:
        log(f"{feed.FEED}: downloaded feed rejected ({e}); keeping the current copy")
        return 1
    path = cache_dir() / "data" / feed.FEED
    try:
        old = read_bounded_bytes(path, feed.MAX_FEED_BYTES) if path.is_file() else None
    except (OSError, ValueError):
        old = None
    if old == raw:
        try:
            os.utime(path)  # counts as checked, for the once-a-day refresh at scan start
        except OSError:
            pass
        log(f"{feed.FEED}: already up to date ({st['channel']}, signed {str(doc.get('created') or '')[:10]})")
        return 0
    if (old is not None and not write_atomic(path.parent / PREVIOUS, old)) or not write_atomic(path, raw) \
            or not set_state(installed_channel=st["channel"]):
        log(f"{feed.FEED}: could not write to {cache_dir() / 'data'}")
        return 1
    d = doc["data"]
    log(f"{feed.FEED}: updated from {st['channel']} (signed {str(doc.get('created') or '')[:10]}, {len(d.get('slopsquatted', []))} slopsquatted "
        f"names, {len(d.get('model_sunsets', []))} model sunsets, {len(d.get('prompt_injection', []))} injection patterns, "
        f"{len(d.get('disabled_rules', []))} disabled rules)")
    return 0


def set_state(**changes: object) -> bool:
    from . import feed

    st = feed.state()
    st.update(changes)
    return write_json(cache_dir() / "data" / feed.STATE, st)


def rollback_feed(log: Callable[[str], None]) -> int:
    """Put the previously installed feed back, after checking its signature and expiry again, and freeze, so
    the next update does not reinstall the feed that was rolled back. Returns 0 on success."""
    from . import feed

    data_dir = cache_dir() / "data"
    prev = data_dir / PREVIOUS
    if not prev.is_file():
        log(f"{feed.FEED}: no previous feed to roll back to")
        return 1
    try:
        raw = read_bounded_bytes(prev, feed.MAX_FEED_BYTES)
        doc = feed.open_feed(raw)
    except (OSError, ValueError, feed.FeedError) as e:
        log(f"{feed.FEED}: the previous feed was rejected ({e}); nothing changed")
        return 1
    if feed.expired(doc):
        log(f"{feed.FEED}: the previous feed expired on {doc['expires'][:10]}; nothing changed")
        return 1
    if not write_atomic(data_dir / feed.FEED, raw) or not set_state(frozen=True):
        log(f"{feed.FEED}: could not write to {data_dir}")
        return 1
    prev.unlink()
    forget_loaded_data()
    log(f"{feed.FEED}: rolled back to the feed signed {doc['created'][:10]} and froze it "
        "(vibeaudit update --unfreeze to take updates again)")
    return 0


def refresh_feed_for_scan(log: Callable[[str], None], fetch: Callable[[str], bytes] = _download) -> None:
    """The opt-in update at scan start (scan --update): only the signed feed, at most once a day, never when
    frozen. A failure is logged and the scan goes on with what is installed."""
    from . import feed

    path = cache_dir() / "data" / feed.FEED
    try:
        fresh = path.is_file() and time.time() - path.stat().st_mtime < SCAN_REFRESH_SECONDS
    except OSError:
        fresh = False
    if fresh or feed.state()["frozen"]:
        return
    if _update_feed(log, fetch) == 0:
        forget_loaded_data()


def update_self(log: Callable[[str], None], run: Optional[Callable[..., int]] = None) -> int:
    """Upgrade the installed package from the repository with pip."""
    cmd = [sys.executable, "-m", "pip", "install", "--upgrade", REPO_URL]
    log("running: " + " ".join(cmd))
    return (run or (lambda c: subprocess.run(c, stdin=subprocess.DEVNULL, timeout=300, check=False).returncode))(cmd)  # noqa: S603 - fixed argument list
