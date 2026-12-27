"""The threat feed's canary and stable channels, on the threat-feed branch (run by the feed workflows).

    python tools/feed_channel.py publish DIR SIGNED_FILE --commit SHA [--rollback]
    python tools/feed_channel.py promote DIR [--days N]
    python tools/feed_channel.py hold DIR --reason TEXT
    python tools/feed_channel.py clear-hold DIR
    python tools/feed_channel.py rollback-ref DIR
    python tools/feed_channel.py health KIND RESULTS_JSON [--baseline FILE]

DIR is a checkout of the threat-feed branch:

    canary/threat_feed.json    signed daily from main by feed.yml
    stable/threat_feed.json    the same signed bytes, copied here by `promote`
    threat_feed.json           a copy of stable, for clients from before the channels
    channels.json              which bundle each channel holds, since when, the promotion history and any hold

publish (feed.yml) writes a newly signed bundle to canary, or with --rollback to canary and stable at once (only
for data that was already stable). promote (feed-promote.yml) holds no key: it copies canary's bytes to stable,
unchanged, once they verify against the public key in the package and have been in canary for N days with no
hold; a bundle whose data equals stable's is a refresh and moves at once. health (feed-rollback.yml) reads a
nightly or benchmark result and exits 1 on a precision drop or an error spike; the workflow then sets a hold,
which stops publishing and promotion until a person clears it, and has feed.yml re-sign the data of
rollback-ref. Plain data only: nothing here runs or ships code. See docs/SELF_UPDATE.md."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vibeaudit import feed, store  # noqa: E402

FEED = "threat_feed.json"
STATE = "channels.json"
PROMOTE_DAYS = 3
HISTORY = 20
SUSPECT_HOURS = 48  # a regression this soon after a promotion blames the promoted bundle
PRECISION_DROP = 0.05  # benchmark: a rule's precision this far under the baseline is a regression
MIN_LABELLED = 5  # ... on at least this many labelled findings
REALWORLD_ERRORS = ("internal analyzer error", "timed out", "skipped due to timeout", "false positive", "exceeds cap")
_COMMIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def load(d: Path) -> dict:
    p = d / STATE
    if p.is_file():
        st = store.read_json(p, max_bytes=store.MAX_JSON_FILE_BYTES)
        if not isinstance(st, dict):
            raise feed.FeedError("invalid channels.json")
    else:
        st = {}
    st.setdefault("canary", None)
    st.setdefault("stable", None)
    st.setdefault("history", [])
    st.setdefault("hold", None)
    return st


def save(d: Path, st: dict) -> None:
    payload = (json.dumps(st, indent=1, sort_keys=True) + "\n").encode("utf-8")
    if not store.write_atomic(d / STATE, payload):
        raise OSError(f"cannot write {d / STATE}")


def describe(raw: bytes, key: Optional[dict] = None) -> dict:
    """Verify a signed bundle (raises feed.FeedError) and say what it is."""
    doc = feed.open_feed(raw, key)
    if feed.expired(doc):
        raise feed.FeedError(f"it expired on {doc['expires'][:10]}")
    data = json.dumps(doc["data"], sort_keys=True).encode("utf-8")
    return {"sha256": hashlib.sha256(raw).hexdigest(), "data_sha256": hashlib.sha256(data).hexdigest(),
            "version": doc["version"], "created": doc["created"]}


def _write(d: Path, channel: str, raw: bytes) -> None:
    (d / channel).mkdir(parents=True, exist_ok=True)
    if not store.write_atomic(d / channel / FEED, raw):
        raise OSError(f"cannot write {d / channel / FEED}")
    if channel == "stable" and not store.write_atomic(d / FEED, raw):
        raise OSError(f"cannot write {d / FEED}")


def publish(d: Path, raw: bytes, commit: str, rollback: bool = False, key: Optional[dict] = None,
            at: Optional[dt.datetime] = None) -> str:
    if not isinstance(commit, str) or not _COMMIT_RE.fullmatch(commit) or ".." in commit:
        raise feed.FeedError(f"invalid commit ref: {commit!r}")
    st = load(d)
    if st["hold"] and not rollback:
        return f"held ({st['hold']['reason']}); nothing published"
    info = {**describe(raw, key), "commit": commit}
    when = (at or now()).isoformat()
    old = st["canary"]
    info["since"] = old["since"] if old and old["data_sha256"] == info["data_sha256"] and not rollback else when
    st["canary"] = info
    _write(d, "canary", raw)
    if rollback:
        st["stable"] = {**info, "promoted": when, "rollback": True}
        st["history"] = (st["history"] + [st["stable"]])[-HISTORY:]
        _write(d, "stable", raw)
    save(d, st)
    return f"published version {info['version']} to canary" + (" and stable (rollback)" if rollback else "")


def promote(d: Path, days: int = PROMOTE_DAYS, key: Optional[dict] = None, at: Optional[dt.datetime] = None) -> str:
    if days < 0:
        raise feed.FeedError("days must be non-negative")
    st = load(d)
    if st["hold"]:
        return f"held ({st['hold']['reason']}); nothing promoted"
    path = d / "canary" / FEED
    if not path.is_file() or not st["canary"]:
        return "no canary bundle"
    raw = store.read_bounded_bytes(path, feed.MAX_FEED_BYTES)
    info = describe(raw, key)  # refuses a bundle that does not verify or has expired
    if info["sha256"] != st["canary"]["sha256"]:
        raise feed.FeedError("canary/threat_feed.json is not the bundle channels.json records")
    stable = st["stable"]
    if stable and stable["sha256"] == info["sha256"]:
        return "stable already has this bundle"
    if stable and info["version"] <= stable["version"]:
        return "canary is not newer than stable"
    at = at or now()
    refresh = bool(stable) and stable["data_sha256"] == info["data_sha256"]
    age = at - dt.datetime.fromisoformat(st["canary"]["since"])
    if not refresh and age < dt.timedelta(days=days):
        return f"canary data is {age.days} day(s) old; promotes after {days}"
    st["stable"] = {**st["canary"], "promoted": at.isoformat()}
    st["history"] = (st["history"] + [st["stable"]])[-HISTORY:]
    _write(d, "stable", raw)
    save(d, st)
    return f"promoted version {info['version']} to stable" + (" (same data, refreshed)" if refresh else "")


def hold(d: Path, reason: str, at: Optional[dt.datetime] = None) -> str:
    st = load(d)
    st["hold"] = {"reason": reason, "at": (at or now()).isoformat()}
    save(d, st)
    return f"held: {reason}"


def clear_hold(d: Path) -> str:
    st = load(d)
    st["hold"] = None
    save(d, st)
    return "hold cleared"


def rollback_ref(d: Path, at: Optional[dt.datetime] = None) -> Optional[str]:
    """The commit whose threat data to re-sign: stable's, unless stable changed within SUSPECT_HOURS, then the one
    stable held before that."""
    st = load(d)
    hist = [h for h in st["history"] if h.get("commit")]
    if not hist:
        return None
    last = hist[-1]
    if (at or now()) - dt.datetime.fromisoformat(last["promoted"]) < dt.timedelta(hours=SUSPECT_HOURS) \
            and len(hist) > 1 and not last.get("rollback"):
        return str(hist[-2]["commit"])
    return str(last["commit"])


# ------------------------------------------------------------------ health of a nightly or benchmark run
def health(kind: str, results: dict, baseline: Optional[dict] = None) -> List[str]:
    """Problems that should roll the feed back: a precision drop (benchmark) or an error spike (nightly)."""
    problems: List[str] = []
    if kind == "realworld":
        for repo in results.get("repos", []):
            problems += [f"{repo.get('name')}: {f}" for f in repo.get("failures", [])
                         if any(k in f for k in REALWORLD_ERRORS)]
    elif kind == "benchmark":
        base = (baseline or {}).get("rules", {})
        for rid, r in sorted(results.get("rules", {}).items()):
            was, cur = (base.get(rid) or {}).get("precision"), r.get("precision")
            if was is None or cur is None or r.get("tp", 0) + r.get("fp", 0) < MIN_LABELLED:
                continue
            if cur < was - PRECISION_DROP:
                problems.append(f"{rid}: precision {cur:.2f}, baseline {was:.2f}")
    else:
        raise ValueError(f"unknown kind {kind!r}")
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("publish")
    p.add_argument("dir", type=Path)
    p.add_argument("signed", type=Path)
    p.add_argument("--commit", required=True)
    p.add_argument("--rollback", action="store_true")
    p = sub.add_parser("promote")
    p.add_argument("dir", type=Path)
    p.add_argument("--days", type=int, default=PROMOTE_DAYS)
    p = sub.add_parser("hold")
    p.add_argument("dir", type=Path)
    p.add_argument("--reason", required=True)
    for name in ("clear-hold", "rollback-ref"):
        sub.add_parser(name).add_argument("dir", type=Path)
    p = sub.add_parser("health")
    p.add_argument("kind", choices=["realworld", "benchmark"])
    p.add_argument("results", type=Path)
    p.add_argument("--baseline", type=Path, default=ROOT / "benchmark" / "baseline.json")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "publish":
            print(publish(a.dir, store.read_bounded_bytes(a.signed, feed.MAX_FEED_BYTES), a.commit, a.rollback))
        elif a.cmd == "promote":
            print(promote(a.dir, a.days))
        elif a.cmd == "hold":
            print(hold(a.dir, a.reason))
        elif a.cmd == "clear-hold":
            print(clear_hold(a.dir))
        elif a.cmd == "rollback-ref":
            ref = rollback_ref(a.dir)
            if not ref:
                print("no stable bundle to roll back to", file=sys.stderr)
                return 1
            print(ref)
        else:
            results = store.loads_json(store.read_bounded_bytes(a.results, 50 * 1024 * 1024).decode("utf-8"))
            base = store.loads_json(store.read_bounded_bytes(a.baseline, 50 * 1024 * 1024).decode("utf-8")) if a.kind == "benchmark" else None
            problems = health(a.kind, results, base)
            for line in problems:
                print(line)
            return 1 if problems else 0
    except (feed.FeedError, OSError, ValueError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
