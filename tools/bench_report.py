"""docs/BENCHMARK.md: precision, recall and F1 per category and per framework, the false negatives, and the
comparison with Semgrep and Bandit. Run through `python tools/benchmark.py report`."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "benchmark"
SLACK = 3  # lines around the known location that still count as detecting it


def framework_of(path: Path) -> str:
    """The main framework of a checked-out repository, from its manifests (a label for grouping, not a claim)."""
    deps = ""
    for f in list(path.glob("package.json")) + list(path.glob("*/package.json")):
        deps += f.read_text(encoding="utf-8", errors="replace")
    for f in list(path.glob("requirements*.txt")) + list(path.glob("pyproject.toml")) + list(path.glob("*/requirements*.txt")) \
            + list(path.glob("*/pyproject.toml")):
        deps += f.read_text(encoding="utf-8", errors="replace").lower()
    if (path / "go.mod").is_file():
        return "go"
    for name, key in (("next.js", '"next"'), ("nestjs", "@nestjs/core"), ("express", '"express"'), ("supabase+react", "@supabase/supabase-js"),
                      ("django", "django"), ("fastapi", "fastapi"), ("flask", "flask")):
        if key in deps:
            return name
    if list(path.glob("**/*.tf"))[:1]:
        return "terraform"
    return "other"


def trace_hit(findings: List[dict], g: dict, slack: int = 3) -> bool:
    """Trace-hit recall: a finding of a matching rule whose source -> propagation -> sink trace (or the sink itself)
    passes within `slack` lines of the labelled location. Reported beside the strict sink-line number, never instead."""
    a, b = g["lines"]
    return any(f["rule"] in g["rules"] and any(fl == g["file"] and a - slack <= ln <= b + slack
                                               for fl, ln in [(f["file"], f["line"]), *f.get("trace", [])])
               for f in findings)

def _f1(p: float, r: float) -> float:
    return 2 * p * r / (p + r) if p + r else 0.0


def _pct(x: float) -> str:
    return f"{x:.0%}"


def build(results: dict, corpus: List[dict], checkout: Callable[[dict], Path], scan_repo: Callable[[dict], List[dict]],
          rules_meta: Dict[str, object], recall_corpus: Optional[List[dict]] = None) -> str:
    all_gt = [g for g in json.loads((BENCH / "recall.json").read_text(encoding="utf-8"))["locations"]
              if g.get("split") not in SEALED_SPLITS]
    repos = {r["name"]: r for r in recall_corpus or corpus}
    found_by_repo: Dict[str, List[dict]] = {}
    for name in sorted({g["repo"] for g in all_gt}):
        found_by_repo[name] = scan_repo(repos[name]) if checkout(repos[name]).is_dir() else []
    detected_all: List[Tuple[dict, bool, bool]] = []  # (location, matching rule within 3 lines, any finding within 3 lines)
    for g in all_gt:
        a, b = g["lines"]
        near = [f for f in found_by_repo[g["repo"]] if f["file"] == g["file"] and a - SLACK <= f["line"] <= b + SLACK]
        detected_all.append((g, any(f["rule"] in g["rules"] for f in near), bool(near)))
        g["trace_hit"] = trace_hit(found_by_repo[g["repo"]], g, SLACK)
    # the original set feeds the per-category tables and the explained misses; the newer set is reported apart
    # the original set has no split; tuned3 (2026-12, authorization) is scored by tools that ask for it, not reported here
    detected = [(g, hit) for g, hit, _ in detected_all if not g.get("split")]
    held = [(g, hit, near) for g, hit, near in detected_all if g.get("split") in NEW_SPLITS]
    gt = [g for g, _ in detected]
    now = new_split_counts(held)
    # tuned3 gets one row in the overall table, and its recall is stored for the release gate (tools/release_gate.py)
    tuned3 = new_split_counts([x for x in detected_all if x[0].get("split") == "tuned3"], ("tuned3",))
    h2, h3 = now["heldout2"], now["heldout3"]
    orig_any = sum(n for g, _, n in detected_all if not g.get("split"))
    # one stored copy of vibeaudit's live recall, read by the comparison here and by the README's comparison
    NOW.write_text(json.dumps({"original": {"locations": len(gt), "matching_rule": sum(h for _, h in detected),
                                            "any_finding": orig_any},
                               **{k: {x: v[x] for x in ("locations", "matching_rule", "any_finding")}
                                  for k, v in {**now, **tuned3}.items()}},
                              indent=1) + "\n", encoding="utf-8", newline="\n")
    f3 = first_run().get("heldout3", {})

    # precision per rule category and per framework, from the labelled findings
    cat_pr: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    fw_pr: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    fw_of = {r["name"]: framework_of(checkout(r)) if checkout(r).is_dir() else "other" for r in corpus}
    for rid, r in results["rules"].items():
        cat = getattr(rules_meta.get(rid), "category", "other")
        for repo, (tp, fp, *_rest) in r.get("by_repo", {}).items():
            cat_pr[cat][0] += tp
            cat_pr[cat][1] += fp
            fw_pr[fw_of.get(repo, "other")][0] += tp
            fw_pr[fw_of.get(repo, "other")][1] += fp

    # recall per category: advisory locations plus seeded cases (expect: markers)
    cat_rc: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    for g, hit in detected:
        cat_rc[g["category"]][0] += hit
        cat_rc[g["category"]][1] += 1
    seeded_cat: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    for rid, r in results["rules"].items():
        if r.get("seeded_expected"):
            cat = getattr(rules_meta.get(rid), "category", "other")
            seeded_cat[cat][0] += r["seeded_found"]
            seeded_cat[cat][1] += r["seeded_expected"]
    fw_rc: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    for g, hit in detected:
        fw_rc[g["framework"]][0] += hit
        fw_rc[g["framework"]][1] += 1

    adv_hit = sum(h for _, h in detected)
    seeded_total = [sum(v[0] for v in seeded_cat.values()), sum(v[1] for v in seeded_cat.values())]
    tp = sum(v[0] for v in cat_pr.values())
    fp = sum(v[1] for v in cat_pr.values())
    lines = [
        "# Benchmark: precision, recall and F1", "",
        "Generated by `python tools/benchmark.py report`; do not edit by hand. Per-rule precision: "
        "[benchmark/RESULTS.md](../benchmark/RESULTS.md).", "",
        "## What is measured", "",
        f"- **Precision** comes from {tp + fp:,} findings on {results['scanned']} pinned repositories, each read in the code and "
        "labelled true or false (both splits, preview rules included).",
        "- **Recall** comes from known vulnerable locations in repositories pinned at the commit before a published "
        "security advisory ([benchmark/recall.json](../benchmark/recall.json)), and from "
        f"{seeded_total[1]} seeded cases (`expect:` markers in tests/fixtures and benchmark/seeded). The advisory "
        f"locations come in two sets: the original {len(gt)}, which the analysis was developed against, and a newer "
        f"set of {len(held)} in {len({g['repo'] for g, _, _ in held})} repositories: tuned2 "
        f"({now['tuned2']['locations']}, which later work may tune on), heldout2 ({h2['locations']}, a development set "
        f"since {HELDOUT2_FROZEN}) and heldout3 ({h3['locations']}, hidden: added on {HELDOUT3_ADDED} and only measured) "
        "(see [Newer advisory sets](#newer-advisory-sets-tuned2-heldout2-heldout3)).",
        "- Seeded cases are written by us, so seeded recall is optimistic: it shows that a rule works on the case it was "
        "written for. The advisory sets are independent: nobody wrote those bugs for this tool.",
        "- **Strict and trace-hit.** The headline recall is strict: a finding of an accepted rule whose own line "
        "(the sink) is within 3 lines of the labelled location. Trace-hit is reported beside it, never instead: a "
        "location also counts when it lies within 3 lines of any step of a matching finding's source -> "
        "propagation -> sink trace (the `trace` in JSON, `codeFlows` in SARIF), which catches a fix made where the"
        " value enters or is built rather than at the sink. Python traces come from the taint engine's recorded "
        "assignments and calls; the regex engines' traces come from a backward slice over the assignments in the "
        "enclosing function (tracing.py), which can follow a name the engine did not.", "",
        "## Overall", "",
        "| Measure | Value |", "| --- | --- |",
        f"| Precision, all labelled findings | {_pct(tp / max(1, tp + fp))} ({tp}/{tp + fp}) |",
        f"| Recall on the original advisory locations (a matching rule within 3 lines) | {_pct(adv_hit / max(1, len(gt)))} ({adv_hit}/{len(gt)}) |",
        f"| Recall on the heldout2 advisory locations, development set (a matching rule within 3 lines) | {_pct(h2['matching_rule'] / max(1, h2['locations']))} ({h2['matching_rule']}/{h2['locations']}) |",
        "| Recall on the hidden heldout3 advisory locations, first run (a matching rule within 3 lines) | "
        + (f"{_pct(f3['matching_rule'] / max(1, f3['locations']))} ({f3['matching_rule']}/{f3['locations']})" if f3 else "not recorded")
        + " |",
        f"| Recall on the tuned3 authorization locations, tuning set (a matching rule within 3 lines) | "
        f"{_pct(tuned3['tuned3']['matching_rule'] / max(1, tuned3['tuned3']['locations']))} "
        f"({tuned3['tuned3']['matching_rule']}/{tuned3['tuned3']['locations']}) |",
        f"| Seeded cases found | {seeded_total[0]}/{seeded_total[1]} |", "",
        "Recall here is location recall: the share of known vulnerable locations reported. It is not recall in the full "
        "sense, because nobody knows every vulnerability in these repositories, so the ground truth is not exhaustive. For "
        "the same reason no F1 is given here: it would combine precision on one set of repositories with location recall "
        "on another. F1 is reported only where every case is labelled exhaustively (the agent-chain projects below).", "",
        "## Per category", "",
        "Advisory recall here is on the original set; the newer sets have their own tables below.", "",
        "| Category | Precision | Advisory recall | Seeded cases found |", "| --- | --- | --- | --- |",
    ]
    for cat in sorted(set(cat_pr) | set(cat_rc) | set(seeded_cat)):
        p = cat_pr[cat][0] / max(1, sum(cat_pr[cat]))
        r = cat_rc[cat][0] / cat_rc[cat][1] if cat_rc[cat][1] else None
        s = seeded_cat[cat]
        lines.append(f"| {cat} | {_pct(p)} ({cat_pr[cat][0]}/{sum(cat_pr[cat])}) | "
                     f"{'n/a' if r is None else f'{_pct(r)} ({cat_rc[cat][0]}/{cat_rc[cat][1]})'} | "
                     f"{f'{s[0]}/{s[1]}' if s[1] else 'n/a'} |")
    lines += ["", "## Per framework", "",
              "Frameworks are read from each repository's manifests; advisory recall (original set) uses the framework of the "
              "vulnerable code.", "",
              "| Framework | Precision | Advisory recall |", "| --- | --- | --- |"]
    for fw in sorted(set(fw_pr) | set(fw_rc)):
        p = fw_pr[fw]
        r = fw_rc[fw]
        lines.append(f"| {fw} | {f'{_pct(p[0] / max(1, sum(p)))} ({p[0]}/{sum(p)})' if sum(p) else 'n/a'} | "
                     f"{f'{_pct(r[0] / r[1])} ({r[0]}/{r[1]})' if r[1] else 'n/a'} |")
    lines += ["", "## False negatives (the misses)", "",
              "Every advisory location vibeaudit does not report, and why:", "",
              "| Advisory | Location | Class | Why it is missed |", "| --- | --- | --- | --- |"]
    for g, hit in detected:
        if not hit:
            lines.append(f"| {g['advisory']} ({g['repo']}) | `{g['file']}:{g['lines'][0]}` | {g['class']} | {g['note']} |")
    lines += ["", "Seeded misses (expected but not found): "
              + (", ".join(f"{rid} {r['seeded_found']}/{r['seeded_expected']}" for rid, r in sorted(results["rules"].items())
                           if r.get("seeded_expected") and r["seeded_found"] < r["seeded_expected"]) or "none") + ".", ""]
    lines += heldout_section(held)
    lines += _comparison((tp, tp + fp))
    lines += ["## Training apps (DVWA, DVNA, NodeGoat)", "",
              "Known vulnerable locations in three deliberately insecure apps (benchmark/training_apps.json); a tool finds "
              "one when it reports any finding within 3 lines of it or of an alternative location listed there.", ""]
    lines += training_table(compare_data()) + [""]
    lines += agent_section(checkout, corpus)
    lines += per_rule_section(results, rules_meta, fw_of)
    lines += ["## Limits", "",
              f"- The original advisory set has {len(gt)} locations in {len({g['repo'] for g in gt})} repositories and the "
              f"newer sets {len(held)}: recall per class is rough (a class with 10 locations is +-30 points). The "
              "newer sets were chosen for the classes vibeaudit targets, so they are not a sample of all vulnerabilities.",
              "- Advisory ground truth is not exhaustive: a repository may have other vulnerable locations nobody has "
              "reported, so advisory numbers are location recall, and no F1 is computed from them.",
              "- Precision labels were made by the maintainers; a blind second labelling is in [docs/LABELLING.md](LABELLING.md).",
              "- The tuned split flatters precision (rules were fixed while looking at it); the held-out split does not "
              "(see benchmark/RESULTS.md).",
              "- \"Detected\" means a finding of a matching rule within 3 lines of the known location; a finding elsewhere "
              "in the same flow does not count.", ""]
    return "\n".join(lines)


NEW_SPLITS = ("tuned2", "heldout2", "heldout3")
# sealed hidden sets: measured only by tools/heldout.py, counts only, and left out of every report here and in compare.py
SEALED_SPLITS = ("heldout4",)
HELDOUT2_FROZEN = "2026-12-07"  # heldout2 is a development set from this date: its misses may be studied
HELDOUT3_ADDED = "2026-12-07"  # heldout3 is hidden: measured, never studied or tuned on

NOW = BENCH / "recall_now.json"  # written by build(): vibeaudit's recall at the last report


def recall_now() -> dict:
    return json.loads(NOW.read_text(encoding="utf-8")) if NOW.is_file() else {}


def new_split_counts(held: List[Tuple[dict, bool, bool]], splits: Tuple[str, ...] = ()) -> Dict[str, dict]:
    """vibeaudit recall per half of the newer advisory set; the shape of benchmark/recall_firstrun.json."""
    out: Dict[str, dict] = {}
    for split in splits or NEW_SPLITS:
        rows = [(g, h, n) for g, h, n in held if g.get("split") == split]
        by_class: Dict[str, List[int]] = {}
        for g, h, n in rows:
            c = by_class.setdefault(g["class"], [0, 0, 0, 0])
            c[0], c[1], c[2], c[3] = c[0] + h, c[1] + n, c[2] + 1, c[3] + bool(g.get("trace_hit"))
        out[split] = {"locations": len(rows), "repositories": len({g["repo"] for g, _, _ in rows}),
                      "matching_rule": sum(h for _, h, _ in rows), "any_finding": sum(n for _, _, n in rows),
                      "trace_hit": sum(bool(g.get("trace_hit")) for g, _, _ in rows),
                      "by_class": dict(sorted(by_class.items()))}
    return out


def first_run() -> dict:
    """The first measurement of the newer set, recorded once and never regenerated."""
    path = BENCH / "recall_firstrun.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def own_original(t: dict) -> List[int]:
    """vibeaudit's original advisory recall (any finding within 3 lines) from the last report, else compare.json."""
    o = recall_now().get("original")
    return [o["any_finding"], o["locations"]] if o else t["recall"]


def new_recall_cell(tool: str, t: dict) -> str:
    """'tuned2 / heldout2 / heldout3' recall (any finding within 3 lines) for one tool. vibeaudit's comes from
    recall_now.json, written by the same report as the newer-set section, so the tables cannot disagree; the
    others come from compare.json and say pending for a set their last run did not cover."""
    r = t.get("recall_new") or {}
    now = recall_now()
    if tool == "vibeaudit" and now:
        r = {s: [now[s]["any_finding"], now[s]["locations"]] for s in NEW_SPLITS if s in now}
    return " / ".join(f"{r[s][0]}/{r[s][1]}" if s in r else "pending" for s in NEW_SPLITS)


def heldout_section(held: List[Tuple[dict, bool, bool]]) -> List[str]:
    """Recall on the newer advisory sets: the recorded first run, now, per class, and Semgrep and Bandit."""
    if not held:
        return []
    now, first = new_split_counts(held), first_run()
    c = compare_data().get("tools", {})
    h3 = [g for g, _, _ in held if g.get("split") == "heldout3"]
    kinds = sorted({g.get("app_type", "") for g in h3} - {""})
    out = ["## Newer advisory sets (tuned2, heldout2, heldout3)", "",
           f"{len(held)} vulnerable locations from {len({g['advisory'] for g, _, _ in held})} published GitHub security "
           "advisories, each pinned at the commit before its fix in an open-source web app, LLM or agent app, or MCP "
           "server. Each location is the code the fix removed or guarded, read in the fix commit and checked against "
           "the pinned checkout. Their repositories are `recall_only` in corpus.json, so they do not count toward "
           "precision. Each set's first run is recorded in "
           "[benchmark/recall_firstrun.json](../benchmark/recall_firstrun.json) and is not regenerated.", "",
           "- **tuned2** and **heldout2** were added on 2026-12-02 and split by repository with a fixed seed before any "
           "miss was studied. tuned2 is for development. heldout2 was only measured until "
           f"{HELDOUT2_FROZEN}; from then on it is a development set too, and its first run (below) is its held-out number.",
           f"- **heldout3** is hidden: {len(h3)} locations from {len({g['advisory'] for g in h3})} advisories in "
           f"{len({g['repo'] for g in h3})} repositories that no other set or corpus entry uses, added on {HELDOUT3_ADDED} "
           f"from these application types: {', '.join(kinds)} ({sum(1 for g in h3 if g.get('monorepo'))} of the "
           "locations sit in monorepos). Its misses are not listed and no rule may be changed because of them; "
           "when a later change is tuned on it, a new hidden set replaces it.", "",
           "| Set | Locations | Repositories | First run, matching rule | First run, any finding | Now, matching rule | "
           "Now, trace-hit | Now, any finding | Semgrep (community), any finding | Bandit, any finding |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for split in NEW_SPLITS:
        n, f = now[split], first.get(split, {})
        def cell(k: str, f: dict = f) -> str:
            return f"{f[k]}/{f['locations']}" if f else "not recorded"
        others = [f"{c[t]['recall_new'][split][0]}/{c[t]['recall_new'][split][1]}"
                  if split in (c.get(t, {}).get("recall_new") or {}) else "pending" for t in ("semgrep", "bandit")]
        out.append(f"| {split} | {n['locations']} | {n['repositories']} | {cell('matching_rule')} | {cell('any_finding')} | "
                   f"{n['matching_rule']}/{n['locations']} ({_pct(n['matching_rule'] / max(1, n['locations']))}) | "
                   f"{n['trace_hit']}/{n['locations']} | {n['any_finding']}/{n['locations']} | {' | '.join(others)} |")
    classes = sorted({g["class"] for g, _, _ in held})
    out += ["", "Per class, now (vibeaudit, matching rule within 3 lines; trace-hit in brackets):", "",
            "| Class | " + " | ".join(NEW_SPLITS) + " |", "| --- |" + " --- |" * len(NEW_SPLITS)]
    for cls in classes:
        cells = []
        for split in NEW_SPLITS:
            v = now[split]["by_class"].get(cls)
            cells.append(f"{v[0]}/{v[2]} ({v[3]})" if v else "-")
        out.append(f"| {cls} | {' | '.join(cells)} |")
    out += ["", "Classes: idor (an object reached by id without an owner check), tenant (data of another tenant or "
            "workspace), auth (an endpoint or route without the authentication or role check it needs), mcp-tool (an MCP "
            "tool that acts without the approval the others require), rag (a knowledge base written without access "
            "control), and the injection classes.", "",
            "Missed tuned2 and heldout2 locations (no matching vibeaudit rule within 3 lines). heldout3 misses are "
            "deliberately not listed.", "",
            "| Set | Advisory | Location | Class |", "| --- | --- | --- | --- |"]
    out += [f"| {g['split']} | {g['advisory']} ({g['repo']}) | `{g['file']}:{g['lines'][0]}` | {g['class']} |"
            for g, h, _ in held if not h and g.get("split") in ("tuned2", "heldout2")]
    return out + [""]


APP_LABEL = {"DVWA": "DVWA (PHP)", "dvna": "DVNA (Node)", "nodegoat": "NodeGoat (Node)"}


def compare_data() -> dict:
    """benchmark/compare.json, with each tool's precision filled in from compare_sample.json and compare_labels.json
    once every sampled finding is labelled (the labels are committed after the CI run that drew the sample)."""
    path = BENCH / "compare.json"
    if not path.is_file():
        return {}
    c = json.loads(path.read_text(encoding="utf-8"))
    sp, lp = BENCH / "compare_sample.json", BENCH / "compare_labels.json"
    if sp.is_file() and lp.is_file():
        samples, labels = json.loads(sp.read_text(encoding="utf-8")), json.loads(lp.read_text(encoding="utf-8"))
        for tool, t in c.get("tools", {}).items():
            keyed = [labels.get(f"{tool}|{x['repo']}|{x['file']}|{x['line']}|{x['rule']}") for x in samples.get(tool) or []]
            if keyed and all(k in ("tp", "fp") for k in keyed):
                t["precision_sample"] = [keyed.count("tp"), len(keyed)]
    return c


def training_table(c: dict) -> List[str]:
    """Recall per deliberately vulnerable app, from benchmark/compare.json (README and docs/BENCHMARK.md share it)."""
    apps = c.get("training_apps") or {}
    if not apps:
        return []
    tools = list(next(iter(apps.values())))
    out = ["| App | " + " | ".join("Semgrep (community)" if t == "semgrep" else t.capitalize() if t == "bandit" else t
                                   for t in tools) + " |", "| --- |" + " --- |" * len(tools)]
    total = {t: [0, 0] for t in tools}
    for app, row in apps.items():
        out.append(f"| {APP_LABEL.get(app, app)} | " + " | ".join(f"{row[t]['found']}/{row[t]['total']}" for t in tools) + " |")
        for t in tools:
            total[t][0] += row[t]["found"]
            total[t][1] += row[t]["total"]
    out.append("| Total | " + " | ".join(f"{total[t][0]}/{total[t][1]}" for t in tools) + " |")
    missed = [f"{APP_LABEL.get(app, app).split(' ')[0]} {m}" for app, row in apps.items() for m in row.get("vibeaudit", {}).get("missed", [])]
    out += ["", "Bandit scans Python only, so it has nothing to report on these PHP and JavaScript apps. "
            + (f"vibeaudit misses: {'; '.join(missed)}." if missed else "vibeaudit finds every listed location.")]
    return out


def agent_section(checkout: Callable[[dict], Path], corpus: List[dict]) -> List[str]:
    """LLM029/LLM030 on benchmark/agents (both splits now, and the first held-out run as recorded) and on the corpus."""
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    sys.path.insert(0, str(ROOT / "src"))
    import agent_bench
    from vibeaudit import agentmap
    from vibeaudit.files import Project

    cases = json.loads((BENCH / "agents" / "cases.json").read_text(encoding="utf-8"))["cases"]
    first = json.loads((BENCH / "agents" / "firstrun.json").read_text(encoding="utf-8"))
    splits = ("tuned", "heldout", "heldout2", "heldout3")
    now = {split: agent_bench.score(split) for split in splits}

    def cell(c: dict) -> str:
        return f"{c['tp']}/{c['tp'] + c['fp']} | {c['tp']}/{c['tp'] + c['fn']}"
    n = {s: sum(1 for c in cases if c["split"] == s) for s in splits}
    first2, first3 = first["heldout2"], first["heldout3"]
    tools = chains = 0
    real = []
    for repo in corpus:
        path = checkout(repo)
        if path.is_dir():
            inv = agentmap.inventory(Project(path))
            tools += len(inv["tools"])  # type: ignore[arg-type]
            for ch in inv["chains"]:  # type: ignore[union-attr]
                chains += 1
                real.append(f"{repo['name']} `{ch['file']}:{ch['line']}` ({ch['rule_id']})")
    return ["## Agent chains (LLM029, LLM030)", "",
            f"benchmark/agents holds {len(cases)} small agent projects labelled with the chains they really have; "
            f"{n['tuned']} were used to build the analysis and {n['heldout']} were held out. Two more splits were each "
            f"written before a feature was built: heldout2 ({n['heldout2']}: handoffs, supervisors, CrewAI delegation "
            f"and task context, toolsets, tool factories) before the agent registration graph, and heldout3 "
            f"({n['heldout3']}: same-named tools in different modules, aliased imports, JS/TS agent constructors and "
            "imported tool collections, agent-as-tool, shared memory, handoff to a payment agent) before graph v2. "
            "Only a split's first run is held out; once the analysis was fixed against a split, its later numbers are "
            "development results. `python tools/agent_bench.py --split heldout3 -v` reproduces the numbers.", "",
            "| Split | LLM029 precision | LLM029 recall | LLM030 precision | LLM030 recall |", "| --- | --- | --- | --- | --- |",
            f"| tuned ({n['tuned']}) | {cell(now['tuned']['LLM029'])} | {cell(now['tuned']['LLM030'])} |",
            f"| held out, first run ({n['heldout']}) | {cell(first['LLM029'])} | {cell(first['LLM030'])} |",
            f"| held out, now: development ({n['heldout']}) | {cell(now['heldout']['LLM029'])} | {cell(now['heldout']['LLM030'])} |",
            f"| heldout2, first run ({n['heldout2']}) | {cell(first2['LLM029'])} | {cell(first2['LLM030'])} |",
            f"| heldout2, now: development ({n['heldout2']}) | {cell(now['heldout2']['LLM029'])} | {cell(now['heldout2']['LLM030'])} |",
            f"| heldout3, first run ({n['heldout3']}) | {cell(first3['LLM029'])} | {cell(first3['LLM030'])} |",
            f"| heldout3, now: development ({n['heldout3']}) | {cell(now['heldout3']['LLM029'])} | {cell(now['heldout3']['LLM030'])} |", "",
            first["note"], "", first2["note"], "", first3["note"], "",
            f"On the main corpus the analysis inventories {tools:,} agent tools and reports {chains} chain"
            f"{'' if chains == 1 else 's'}: {', '.join(real) or 'none'}. Each is labelled in benchmark/labels. One real "
            "chain is too few to estimate recall on real code.", ""]


def _comparison(own: Tuple[int, int] = (0, 0)) -> List[str]:
    """Semgrep and Bandit against vibeaudit. vibeaudit's recall and precision cells come from this run of the
    generator (the same numbers as the sections above), the other tools' from benchmark/compare.json."""
    head = ["## Compared with Semgrep and Bandit", ""]
    c = compare_data()
    if not c:
        return head + ["Not yet run: the comparison runs in CI (`.github/workflows/compare.yml`, Linux, manual and weekly) "
                       "and its results are committed to benchmark/compare.json.", ""]
    out = head + [c.get("method", ""), "",
                  f"Last comparison run: {c.get('run', {}).get('date', 'not recorded')}"
                  + (f" (Semgrep {c['run']['semgrep']}, Bandit {c['run']['bandit'].split()[-1]}, vibeaudit at "
                     f"{c['run']['vibeaudit_commit'][:12]})" if c.get("run") else "") + ". Precision for Semgrep "
                  "and Bandit comes from the labelled sample in benchmark/compare_sample.json.", "",
                  "| Tool | Original advisory recall | Newer advisory recall, " + " / ".join(NEW_SPLITS) +
                  " | Findings on the corpus | False positives | Precision | Run time |",
                  "| --- | --- | --- | --- | --- | --- | --- |"]
    for tool, t in c["tools"].items():
        prec = t.get("precision_sample")
        secs = f"{t['seconds'] / 60:.0f} min" if t.get("seconds") else "not recorded"
        if tool == "vibeaudit":
            orig = own_original(t)
            out.append(f"| vibeaudit | {orig[0]}/{orig[1]} | {new_recall_cell(tool, t)} | {own[1]:,} | {own[1] - own[0]:,} "
                       f"(every finding labelled) | {_pct(own[0] / max(1, own[1]))} ({own[0]}/{own[1]}) | {secs} |")
            continue
        fp = f"{prec[1] - prec[0]} of {prec[1]} sampled" if prec else "not yet labelled"
        cell = f"about {_pct(prec[0] / max(1, prec[1]))} ({prec[0]}/{prec[1]} in a random sample)" if prec else "not yet labelled"
        out.append(f"| {tool} | {t['recall'][0]}/{t['recall'][1]} | {new_recall_cell(tool, t)} | {t['findings']:,} | {fp} | "
                   f"{cell} | {secs} |")
    out += ["", "Recall cells count a location when the tool reports any finding within 3 lines of it: one definition "
            "for every tool, looser than vibeaudit's own recall above, which needs a matching rule."]
    langs = sorted({lang for t in c["tools"].values() for lang in t.get("recall_by_language", {})})
    if langs:
        out += ["", "Advisory location recall by language (all advisory sets together, any finding within 3 lines):", "",
                "| Tool | " + " | ".join(langs) + " | Languages with findings on the corpus |",
                "| --- |" + " --- |" * (len(langs) + 1)]
        for tool, t in c["tools"].items():
            r = t.get("recall_by_language", {})
            out.append(f"| {tool} | " + " | ".join(f"{r[x][0]}/{r[x][1]}" if x in r else "-" for x in langs)
                       + f" | {', '.join(t.get('finding_languages', [])) or '-'} |")
    classes = sorted({k for t in c["tools"].values() for k in t.get("recall_by_class", {})})
    if classes:
        out += ["", "Advisory location recall by vulnerability class (all advisory sets together):", "",
                "| Tool | " + " | ".join(classes) + " |", "| --- |" + " --- |" * len(classes)]
        for tool, t in c["tools"].items():
            r = t.get("recall_by_class", {})
            out.append(f"| {tool} | " + " | ".join(f"{r[x][0]}/{r[x][1]}" if x in r else "-" for x in classes) + " |")
    if c.get("overlap") is not None:
        out += ["", f"Advisory locations found by more than one tool: {c['overlap']}."]
    out += ["", "CodeQL is left out. It cannot run fairly offline on this corpus: Go and Java extraction builds each "
            "project and downloads its dependencies, many pinned commits no longer build, and creating a database per "
            "language for every repository does not fit the runner's time budget. A CodeQL run on only the repositories "
            "that happen to build would be compared on a different set of locations from the other tools."]
    return out + ["", c.get("limits", ""), ""]


LANG = {".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
        ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".php": "PHP", ".rb": "Ruby", ".erb": "Ruby",
        ".java": "Java", ".kt": "Kotlin", ".cs": "C#", ".cshtml": "C#", ".rs": "Rust", ".dart": "Dart", ".vue": "Vue",
        ".svelte": "Svelte", ".html": "HTML", ".tf": "Terraform", ".sql": "SQL", ".yml": "YAML", ".yaml": "YAML",
        ".json": "JSON", ".toml": "TOML", ".rules": "Firebase rules", ".env": "dotenv", ".swift": "Swift"}


def language_of(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    if name.startswith(".env"):
        return "dotenv"
    if name in ("Dockerfile", "dockerfile"):
        return "Dockerfile"
    return LANG.get("." + name.rsplit(".", 1)[-1].lower() if "." in name else "", "other")


def per_rule_section(results: dict, rules_meta: Dict[str, object], fw_of: Dict[str, str]) -> List[str]:
    """Per rule: TP, FP, precision, labelled count, languages and frameworks it was measured on, and status.
    Recall and F1 are given only for the rules with exhaustive ground truth (the agent-chain projects)."""
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import agent_bench

    langs: Dict[str, set] = defaultdict(set)
    for f in sorted((BENCH / "labels").glob("*.json")):
        data = json.loads(f.read_text(encoding="utf-8"))
        for x in data.get("findings", []):
            if x.get("verdict") in ("tp", "fp"):
                langs[x["rule"]].add(language_of(x["file"]))
    held = set(results.get("heldout", []))
    out = ["## Per rule", "",
           "Every rule with at least one labelled finding on the precision corpus. TP and FP count labelled findings "
           "(both splits, a stable rule's findings in preview languages included); held-out precision is the "
           "number that decides whether a preview rule may become stable (STABILITY.md). Languages are those of the "
           "labelled findings' files, frameworks those of their repositories (read from manifests). A rule that "
           "reports nothing in a language has not been measured there. Seeded cases are written by us for each rule, so "
           "they show a rule works on its own example, not its recall.", "",
           "No recall or F1 per rule is given here: nobody knows every vulnerability in the corpus repositories, so "
           "there is no exhaustive ground truth to count misses against. The one place with exhaustive ground truth "
           "is benchmark/agents, where every project is labelled with all the chains it has; recall and F1 for its "
           "two rules follow the table.", "",
           "| Rule | Status | TP | FP | Precision | Labelled | Held-out precision | Seeded cases found | Languages | Frameworks |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    quiet = []
    for rid, r in sorted(results["rules"].items()):
        rows = r.get("by_repo", {})
        tp, fp = sum(v[0] for v in rows.values()), sum(v[1] for v in rows.values())
        if not tp + fp:
            quiet.append(rid)
            continue
        htp = sum(v[0] for k, v in rows.items() if k in held)
        hfp = sum(v[1] for k, v in rows.items() if k in held)
        fws = sorted({fw_of.get(k, "other") for k, v in rows.items() if v[0] + v[1]})
        seeded = f"{r['seeded_found']}/{r['seeded_expected']}" if r.get("seeded_expected") else "-"
        out.append(f"| {rid} | {'preview' if r['preview'] else 'stable'} | {tp} | {fp} | {_pct(tp / (tp + fp))} | {tp + fp} | "
                   f"{f'{_pct(htp / (htp + hfp))} ({htp}/{htp + hfp})' if htp + hfp else 'none held out'} | {seeded} | "
                   f"{', '.join(sorted(langs.get(rid, set()))) or '-'} | {', '.join(fws)} |")
    out += ["", f"Rules with no labelled finding on the corpus ({len(quiet)}), measured on seeded cases only: "
            + ", ".join(quiet) + ".", "",
            "Exhaustive ground truth (benchmark/agents, every split, now):", "",
            "| Rule | TP | FP | FN | Precision | Recall | F1 |", "| --- | --- | --- | --- | --- | --- | --- |"]
    every = agent_bench.score("all")
    for rid in ("LLM029", "LLM030"):
        t = every[rid]
        p_, r_ = t["tp"] / max(1, t["tp"] + t["fp"]), t["tp"] / max(1, t["tp"] + t["fn"])
        out.append(f"| {rid} | {t['tp']} | {t['fp']} | {t['fn']} | {_pct(p_)} | {_pct(r_)} | {_pct(_f1(p_, r_))} |")
    return out + ["", "These include the development splits, so they are optimistic; the first-run rows in "
                  "[Agent chains](#agent-chains-llm029-llm030) are the held-out estimate.", ""]
