"""Recall and false positives of the VOICE rules on the independent voice-AI set (benchmark/voice_external.json).

    python tools/voice_external.py            # fetch every repo at its pinned commit, scan, score
    python tools/voice_external.py --json out.json

Matching is by function: a flaw is found when a finding of a rule listed for its class is inside the labelled function
(from its first decorator to its last line). Every VOICE finding that is not inside a labelled function of a class its
rule is listed for is a false positive. Repos that cannot be fetched are skipped and reported, never counted.
"""
from __future__ import annotations

import argparse
import ast
import warnings
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

from realworld_regression import checkout_path, default_cache_dir, fetch_repo  # noqa: E402
from vibeaudit.scanner import Options, scan  # noqa: E402

MANIFEST = ROOT / "benchmark" / "voice_external.json"


def load() -> Dict[str, Any]:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def span(source: str, line: int) -> Optional[Tuple[int, int]]:
    """Lines of the function defined at `line`, decorators included."""
    with warnings.catch_warnings():  # third-party code: invalid escapes in strings
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno == line:
            first = min([d.lineno for d in node.decorator_list] + [node.lineno])
            return first, node.end_lineno or node.lineno
    return None


def score(manifest: Dict[str, Any], findings: Dict[str, List[Any]], spans: Dict[str, Tuple[int, int]]) -> Dict[str, Any]:
    """`findings` maps a repo URL to its findings (missing = not fetched); `spans` maps a flaw id to its function lines."""
    classes = manifest["classes"]
    rows, matched = [], set()
    for e in manifest["flaws"]:
        fs = findings.get(e["repo"])
        lo, hi = spans.get(e["id"], (0, -1))
        hits = [] if fs is None else [f for f in fs if f.rule_id in classes[e["class"]] and f.file == e["file"]
                                      and lo <= f.line <= hi]
        matched.update(id(f) for f in hits)
        rows.append({"id": e["id"], "class": e["class"], "found": hits[0].rule_id if hits else ("" if fs is not None else None),
                     "skipped": fs is None})
    fps = [{"repo": url.rsplit("/", 1)[-1], "rule": f.rule_id, "file": f.file, "line": f.line}
           for url, fs in findings.items() for f in fs if f.rule_id.startswith("VOICE") and id(f) not in matched]
    primary = {rules[0]: c for c, rules in reversed(list(classes.items()))}
    per_class = {c: {"labelled": 0, "found": 0, "false_positives": 0} for c in classes}
    for r in rows:
        if not r["skipped"]:
            per_class[r["class"]]["labelled"] += 1
            per_class[r["class"]]["found"] += bool(r["found"])
    for fp in fps:
        per_class[primary.get(fp["rule"], next(iter(classes)))]["false_positives"] += 1
    return {"flaws": rows, "false_positives": fps, "per_class": per_class}


def run(cache: Optional[Path] = None) -> Dict[str, Any]:
    manifest = load()
    cache = cache or default_cache_dir()
    pins = {e["repo"]: e["commit"] for e in manifest["flaws"] + manifest["clean"]}
    findings: Dict[str, List[Any]] = {}
    spans: Dict[str, Tuple[int, int]] = {}
    problems: List[str] = []
    for url, commit in sorted(pins.items()):
        repo = {"name": url.rsplit("/", 1)[-1], "url": url + ".git", "commit": commit}
        ok, why = fetch_repo(repo, cache)
        if not ok:
            problems.append(f"skipped {repo['name']}: {why}")
            continue
        path = checkout_path(repo, cache)
        for e in manifest["flaws"]:
            if e["repo"] == url:
                text = (path / e["file"]).read_text(encoding="utf-8")
                got = span(text, e["line"])
                if not got or text.split("\n")[e["line"] - 1].strip()[:80] != e["anchor"]:
                    problems.append(f"{e['id']}: line {e['line']} of {e['file']} is not `{e['anchor']}`")
                else:
                    spans[e["id"]] = got
        res = scan(str(path), Options(offline=True, external="none", include_preview=True, min_severity="info", cache=False))
        findings[url] = res.findings
    out = score(manifest, findings, spans)
    out["problems"] = problems
    scored = [r for r in out["flaws"] if not r["skipped"]]
    out.update(found=sum(1 for r in scored if r["found"]), scored=len(scored), total=len(out["flaws"]))
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--json", help="write the result here")
    a = ap.parse_args(argv)
    res = run()
    for r in res["flaws"]:
        state = "skipped" if r["skipped"] else (f"found by {r['found']}" if r["found"] else "missed")
        print(f"{r['id']:4} {r['class']:24} {state}")
    print("\nclass                    recall   false positives")
    for c, v in res["per_class"].items():
        print(f"{c:24} {v['found']}/{v['labelled']:<6} {v['false_positives']}")
    for fp in res["false_positives"]:
        print(f"false positive: {fp['rule']} {fp['repo']} {fp['file']}:{fp['line']}")
    for p in res["problems"]:
        print("note:", p)
    print(f"recall {res['found']}/{res['scored']} (of {res['total']} flaws), {len(res['false_positives'])} false positives")
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
