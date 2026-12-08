"""Class-correct recall on the voice ground-truth set (benchmark/voice_manifest.json).

    python tools/voice_recall.py            # fetch the three repos at their v3.0.0 release commits, scan, score
    python tools/voice_recall.py --json out.json

A flaw counts as found when a finding of a rule listed for its class is in the same file within `tolerance` lines.
Repos that cannot be fetched (offline) are skipped and reported, never counted as misses.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

from realworld_regression import checkout_path, default_cache_dir, fetch_repo  # noqa: E402
from vibeaudit.scanner import Options, scan  # noqa: E402

MANIFEST = ROOT / "benchmark" / "voice_manifest.json"


def load() -> Dict[str, Any]:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def score(manifest: Dict[str, Any], findings: Dict[str, List[Any]]) -> List[Dict[str, Any]]:
    """Per flaw: found or not, and the rule that found it. `findings` maps a repo URL to its findings (or is missing)."""
    tol = manifest["tolerance"]
    out = []
    for e in manifest["flaws"]:
        rules = set(manifest["classes"][e["class"]])
        fs = findings.get(e["repo"])
        hit = None if fs is None else next(
            (f.rule_id for f in fs if f.rule_id in rules and f.file == e["file"] and abs(f.line - e["line"]) <= tol), "")
        out.append({"id": e["id"], "class": e["class"], "found": hit, "skipped": fs is None})
    return out


def run(cache: Optional[Path] = None) -> Dict[str, Any]:
    manifest = load()
    cache = cache or default_cache_dir()
    findings: Dict[str, List[Any]] = {}
    problems: List[str] = []
    for url in sorted({e["repo"] for e in manifest["flaws"]}):
        commit = next(e["commit"] for e in manifest["flaws"] if e["repo"] == url)
        repo = {"name": url.rsplit("/", 1)[-1], "url": url + ".git", "commit": commit}
        ok, why = fetch_repo(repo, cache)
        if not ok:
            problems.append(f"skipped {repo['name']}: {why}")
            continue
        path = checkout_path(repo, cache)
        for e in manifest["flaws"]:  # the anchors prove each flaw was found in the code, not guessed
            if e["repo"] == url:
                text = (path / e["file"]).read_text(encoding="utf-8").split("\n")
                if e["line"] > len(text) or text[e["line"] - 1].strip()[:80] != e["anchor"]:
                    problems.append(f"{e['id']}: line {e['line']} of {e['file']} no longer reads {e['anchor']!r}")
        res = scan(str(path), Options(offline=True, external="none", include_preview=True, min_severity="info", cache=False))
        findings[url] = res.findings
    rows = score(manifest, findings)
    scored = [r for r in rows if not r["skipped"]]
    return {"found": sum(1 for r in scored if r["found"]), "scored": len(scored), "total": len(rows),
            "flaws": rows, "problems": problems}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--json", help="write the result here")
    a = ap.parse_args(argv)
    res = run()
    for r in res["flaws"]:
        state = "skipped" if r["skipped"] else (f"found by {r['found']}" if r["found"] else "missed")
        print(f"{r['id']:7} {r['class']:26} {state}")
    for p in res["problems"]:
        print("note:", p)
    print(f"recall {res['found']}/{res['scored']} (of {res['total']} flaws)")
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
