"""Second-labeller kit: a blind, stratified sample of labelled findings, and agreement with the maintainers' labels.

    python tools/labelling_kit.py sample              # writes benchmark/second-label/sample.json (no verdicts, no code)
    python tools/labelling_kit.py sample-legacy [--priority P0|P1|P2] [--out DIR]
    python tools/labelling_kit.py show                # prints each item with its code, from your checkout
    python tools/labelling_kit.py export SHEET.csv    # a blank answer sheet (no verdicts, no code) for a spreadsheet
    python tools/labelling_kit.py kappa ANSWERS       # agreement with the maintainers' labels
    python tools/labelling_kit.py kappa A B           # agreement between two reviewers, without the maintainers
    python tools/labelling_kit.py report A B --reviewer-a-id ID1 --reviewer-b-id ID2 [--tuner-id T]

`show` needs the corpus checked out (python tools/benchmark.py fetch). Answers are a JSON object
{"<id>": "tp" | "fp", ...} keyed by the ids in sample.json, or the CSV from `export` with its verdict column filled
in. `kappa` prints raw agreement and Cohen's kappa and writes the disagreements next to the first answers file
(<name>.disagreements.json). See docs/LABELLING.md.
"""
from __future__ import annotations

import csv
import json
import random
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests"), str(ROOT / "tools")]
import benchmark as B  # noqa: E402

OUT = ROOT / "benchmark" / "second-label"
SIZE = 150
SEED = 1509
CONTEXT = 6


def _labels() -> List[dict]:
    out = []
    for repo in B.corpus():
        for lb in B.load_labels(repo["name"]):
            out.append(dict(lb, repo=repo["name"]))
    return out


def sample() -> int:
    """No code goes into the committed sample: the corpus is third-party code, and secret findings would carry
    the secret. `show` prints the code from the labeller's own checkout."""
    from vibeaudit.rules import RULES

    labels = _labels()
    by_cat: Dict[str, List[dict]] = defaultdict(list)
    for lb in labels:
        by_cat[getattr(RULES.get(lb["rule"]), "category", "other")].append(lb)
    rnd = random.Random(SEED)  # noqa: S311 - deterministic benchmark sampling, not security/crypto
    picked: List[dict] = []
    # proportional to each category's share, at least 3 per category, so rare categories are represented
    for _cat, items in sorted(by_cat.items()):
        n = max(3, round(SIZE * len(items) / len(labels)))
        picked += rnd.sample(items, min(n, len(items)))
    rnd.shuffle(picked)
    picked = picked[:SIZE]
    repos = {r["name"]: r for r in B.corpus()}
    items, key = [], {}
    for i, lb in enumerate(picked, 1):
        sid = f"S{i:03d}"
        rule = RULES.get(lb["rule"])
        repo = repos[lb["repo"]]
        items.append({"id": sid, "repo": repo["url"], "commit": repo["commit"], "file": lb["file"], "line": lb["line"],
                      "rule": lb["rule"], "title": getattr(rule, "title", ""), "why": getattr(rule, "why", "")})
        key[sid] = {"repo": lb["repo"], "rule": lb["rule"], "file": lb["file"], "line": lb["line"]}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "sample.json").write_text(json.dumps({"seed": SEED, "items": items}, indent=1) + "\n", encoding="utf-8")
    (OUT / "key.json").write_text(json.dumps(key, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(items)} findings to {OUT / 'sample.json'}")
    return 0


def show() -> int:
    items = json.loads((OUT / "sample.json").read_text(encoding="utf-8"))["items"]
    key = json.loads((OUT / "key.json").read_text(encoding="utf-8"))
    repos = {r["name"]: r for r in B.corpus()}
    for it in items:
        path = B.checkout_path(repos[key[it["id"]]["repo"]]) / it["file"]
        print(f"=== {it['id']}  {it['rule']} {it['title']}")
        print(f"    {it['repo']} @ {it['commit'][:12]}  {it['file']}:{it['line']}")
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            print("    (not checked out: run python tools/benchmark.py fetch)")
            continue
        for n in range(max(0, it["line"] - CONTEXT - 1), min(len(lines), it["line"] + CONTEXT)):
            print(f"{'>' if n + 1 == it['line'] else ' '}{n + 1:5}  {lines[n][:160]}")
    return 0


def export(path: str) -> int:
    """The blind sample as a CSV answer sheet: what to look at and an empty verdict column, nothing else."""
    items = json.loads((OUT / "sample.json").read_text(encoding="utf-8"))["items"]
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "repo", "commit", "file", "line", "rule", "title", "verdict", "note"])
        for it in items:
            w.writerow([it["id"], it["repo"], it["commit"], it["file"], it["line"], it["rule"], it["title"], "", ""])
    print(f"wrote {len(items)} rows to {path}; fill in verdict with tp or fp")
    return 0


def read_answers(path: str) -> Dict[str, str]:
    """{id: "tp" | "fp"} from a JSON answers file or a filled-in CSV sheet; anything else is skipped."""
    text = Path(path).read_text(encoding="utf-8-sig")
    if path.endswith(".json"):
        rows = json.loads(text)
    else:
        rows = {r["id"]: r.get("verdict", "") for r in csv.DictReader(text.splitlines())}
    return {k: v.strip().lower() for k, v in rows.items() if v and v.strip().lower() in ("tp", "fp")}


def agreement(pairs: List[tuple]) -> tuple:
    """(raw agreement, Cohen's kappa) of (id, a, b) verdict pairs."""
    n = len(pairs)
    agree = sum(a == b for _, a, b in pairs) / n
    expected = sum((sum(a == v for _, a, _b in pairs) / n) * (sum(b == v for _, _a, b in pairs) / n)
                   for v in ("tp", "fp"))
    return agree, (agree - expected) / (1 - expected) if expected < 1 else 1.0


def kappa(answers_path: str, other_path: str = "") -> int:
    answers = read_answers(answers_path)
    key = json.loads((OUT / "key.json").read_text(encoding="utf-8"))
    if other_path:  # two reviewers: the maintainers' labels play no part
        other = read_answers(other_path)
        pairs = [(sid, answers[sid], other[sid]) for sid in sorted(answers) if sid in other]
        names = (Path(answers_path).stem, Path(other_path).stem)
    else:
        truth = {(lb["repo"], lb["rule"], lb["file"], lb["line"]): lb["verdict"] for lb in _labels()}
        pairs = []
        for sid, verdict in sorted(answers.items()):
            k = key.get(sid)
            mine = truth.get((k["repo"], k["rule"], k["file"], k["line"])) if k else None
            if mine:
                pairs.append((sid, mine, verdict))
        names = ("maintainers", Path(answers_path).stem)
    if not pairs:
        print("no comparable answers")
        return 1
    agree, k = agreement(pairs)
    print(f"{len(pairs)} findings compared: raw agreement {agree:.1%}, Cohen's kappa {k:.2f}")
    print(f"{names[0]} tp/fp: {sum(a == 'tp' for _, a, _b in pairs)}/{sum(a == 'fp' for _, a, _b in pairs)}; "
          f"{names[1]} tp/fp: {sum(b == 'tp' for _, _a, b in pairs)}/{sum(b == 'fp' for _, _a, b in pairs)}")
    items = {it["id"]: it for it in json.loads((OUT / "sample.json").read_text(encoding="utf-8"))["items"]}
    diff = [{"id": sid, "rule": items[sid]["rule"], "repo": items[sid]["repo"], "commit": items[sid]["commit"],
             "file": items[sid]["file"], "line": items[sid]["line"], names[0]: a, names[1]: b}
            for sid, a, b in pairs if a != b and sid in items]
    out = Path(answers_path).with_suffix(".disagreements.json")
    out.write_text(json.dumps({"compared": len(pairs), "raw_agreement": round(agree, 4), "kappa": round(k, 4),
                               "disagreements": diff}, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(diff)} disagreements written to {out}")
    return 0


def sample_legacy(priority: str = "", out_dir: Path = OUT) -> int:
    """Blind sample targeting grandfathered legacy-evidence stable rules, optionally filtered by P0/P1/P2."""
    import validation_programme as VP
    from vibeaudit.rules import RULES

    queue = VP.build_queue()
    target_rules = {
        str(it["rule_id"])
        for it in queue["rules"]  # type: ignore[attr-defined]
        if not priority or it["priority"] == priority.upper()
    }
    labels = [lb for lb in _labels() if lb["rule"] in target_rules]
    if not labels:
        print("no labelled findings match the requested legacy-rule priority")
        return 1
    rnd = random.Random(SEED)  # noqa: S311 - deterministic benchmark sampling, not security/crypto
    picked = rnd.sample(labels, min(SIZE, len(labels)))
    repos = {r["name"]: r for r in B.corpus()}
    items, key = [], {}
    for i, lb in enumerate(picked, 1):
        sid = f"L{i:03d}"
        rule = RULES.get(lb["rule"])
        repo = repos[lb["repo"]]
        items.append({
            "id": sid, "repo": repo["url"], "commit": repo["commit"], "file": lb["file"], "line": lb["line"],
            "rule": lb["rule"], "split": "heldout" if repo.get("heldout") else "tuned",
            "title": getattr(rule, "title", ""), "why": getattr(rule, "why", ""),
        })
        key[sid] = {"repo": lb["repo"], "rule": lb["rule"], "file": lb["file"], "line": lb["line"]}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sample.json").write_text(json.dumps({"seed": SEED, "legacy_only": True, "items": items}, indent=1) + "\n", encoding="utf-8")
    (out_dir / "key.json").write_text(json.dumps(key, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(items)} legacy findings to {out_dir / 'sample.json'}")
    return 0


def report(args: List[str]) -> int:
    """Delegate dual-reviewer certification metrics (kappa, Wilson CI, per-rule precision, tuned vs held-out)."""
    import argparse
    import validation_programme as VP

    p = argparse.ArgumentParser(prog="labelling_kit.py report")
    p.add_argument("answers_a")
    p.add_argument("answers_b")
    p.add_argument("--reviewer-a-id", required=True)
    p.add_argument("--reviewer-b-id", required=True)
    p.add_argument("--tuner-id", default="")
    p.add_argument("--sample", default=str(OUT / "sample.json"))
    p.add_argument("--min-kappa", type=float, default=VP.DEFAULT_MIN_KAPPA)
    p.add_argument("--out", default="")
    ns = p.parse_args(args)
    code, rep = VP.certify_annotations(
        Path(ns.answers_a), Path(ns.answers_b),
        ns.reviewer_a_id, ns.reviewer_b_id, Path(ns.sample),
        tuner_id=ns.tuner_id, min_kappa=ns.min_kappa,
    )
    txt = json.dumps(rep, indent=1) + "\n"
    if ns.out:
        Path(ns.out).write_text(txt, encoding="utf-8", newline="\n")
    print(txt, end="")
    return code


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "sample":
        sys.exit(sample())
    if len(sys.argv) >= 2 and sys.argv[1] == "sample-legacy":
        prio = ""
        out = OUT
        i = 2
        while i < len(sys.argv):
            if sys.argv[i] == "--priority" and i + 1 < len(sys.argv):
                prio = sys.argv[i + 1]
                i += 2
            elif sys.argv[i] == "--out" and i + 1 < len(sys.argv):
                out = Path(sys.argv[i + 1])
                i += 2
            else:
                i += 1
        sys.exit(sample_legacy(prio, out))
    if len(sys.argv) >= 2 and sys.argv[1] == "show":
        sys.exit(show())
    if len(sys.argv) >= 3 and sys.argv[1] == "export":
        sys.exit(export(sys.argv[2]))
    if len(sys.argv) >= 3 and sys.argv[1] == "kappa":
        sys.exit(kappa(sys.argv[2], sys.argv[3] if len(sys.argv) >= 4 else ""))
    if len(sys.argv) >= 4 and sys.argv[1] == "report":
        sys.exit(report(sys.argv[2:]))
    print(__doc__)
    sys.exit(2)
