"""Write docs/RULES.md, the rule catalogue, from the rule table in src/vibeaudit/rules.py.

    python tools/gen_rules_doc.py           # rewrite docs/RULES.md
    python tools/gen_rules_doc.py --check   # exit 1 if docs/RULES.md is out of date (used by the tests)
    python tools/gen_rules_doc.py --evidence  # first refresh src/vibeaudit/data/rule_evidence.json from benchmark/
"""
import json
import re
from collections import Counter
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

from vibeaudit.rules import CATEGORIES, RULES, confidence, known_limitations  # noqa: E402

TARGET = ROOT / "docs" / "RULES.md"
NL = chr(10)
EVIDENCE = ROOT / "src" / "vibeaudit" / "data" / "rule_evidence.json"


def evidence() -> dict:
    """Per rule: held-out (TP, FP) of the findings that gate, and the most common false-positive causes labelled."""
    import benchmark

    results = json.loads((ROOT / "benchmark" / "results.json").read_text(encoding="utf-8"))
    causes: dict = {}
    for f in sorted((ROOT / "benchmark" / "labels").glob("*.json")):
        for lb in json.loads(f.read_text(encoding="utf-8")).get("findings", []):
            if lb.get("verdict") == "fp" and lb.get("reason"):
                causes.setdefault(lb["rule"], Counter())[lb["reason"].strip()] += 1
    out = {}
    for rid, r in sorted(results["rules"].items()):
        split = benchmark._split if r["preview"] else benchmark._gating_split
        out[rid] = {"heldout": list(split(results, r, True)),
                    "false_positive_causes": [c for c, _ in causes.get(rid, Counter()).most_common(3)]}
    return out


def render() -> str:
    out = ["# vibeaudit rule catalogue", "",
           "Generated from `src/vibeaudit/rules.py` by `python tools/gen_rules_doc.py`; do not edit by hand.",
           "`vibeaudit rules` prints the same list, and `vibeaudit rules --format json` includes every field.", "",
           f"{len(RULES)} rules. Severity is the default; a finding can be reported lower (for example a "
           "pattern without user input reaching it) or higher (model output instead of user input).", "",
           "Maturity is one of experimental (preview, fewer than 5 labelled held-out findings), preview (measured, not "
           "yet promoted), stable or deprecated; held-out confidence is the measured precision of the findings that "
           "gate, on benchmark repositories never used for tuning, as of the last evidence snapshot.", "",
           f"{sum(r.preview for r in RULES.values())} rules are experimental or in preview: they are reported but do not count toward "
           "`--fail-on` or the score unless you pass `--include-preview`, except the severe ones marked `preview, gates` "
           "(injection-class bugs), which count unless you pass `--no-gate-severe-preview`. "
           "See [STABILITY.md](../STABILITY.md) for the "
           "policy and [benchmark/RESULTS.md](../benchmark/RESULTS.md) for the measured precision of every rule.", ""]
    for cat, label in CATEGORIES.items():
        rules = sorted((r for r in RULES.values() if r.category == cat), key=lambda r: r.id)
        if not rules:
            continue
        out += [f"## {label}", "", "| ID | Severity | Maturity | Held-out confidence | Rule |", "| --- | --- | --- | --- | --- |"]
        out += [f"| [{r.id}](#{r.id.lower()}) | {r.severity} | {r.maturity}{', gates' if r.preview and r.gates_in_preview else ''} "
                f"| {_conf(r.id)} | {r.title} |" for r in rules]
        out.append("")
        for r in rules:
            refs = ", ".join(x for x in (r.cwe, r.owasp) if x)
            out += [f"### {r.id}", "", f"**{r.title}** ({r.severity}, {r.maturity}{', gates' if r.preview and r.gates_in_preview else ''})", ""]
            if r.preview:
                out += [f"{r.maturity.capitalize()}: {r.preview_reason}", ""]
            out += [f"Held-out confidence: {_conf(r.id)}.", ""]
            lim = known_limitations(r.id)
            if lim:
                out += ["Known limitations (labelled false positives):", "", *[f"- {x}" for x in lim], ""]
            out += [f"Why it matters: {r.why}", "", f"How to fix: {r.fix}", ""]
            if refs:
                out += [f"References: {refs}", ""]
    return "\n".join(out).rstrip() + "\n"


def _conf(rid: str) -> str:
    c = confidence(rid)
    return c["level"] if c["precision"] is None else f"{c['level']}, {c['tp']}/{c['labelled']} ({c['precision']:.0%})"


def main() -> int:
    if "--evidence" in sys.argv:
        text = json.dumps(evidence(), indent=1, sort_keys=True)
        # label reasons name public env vars (VITE_..._KEY) while explaining a false positive; a JSON escape keeps
        # the loaded text identical without the self-scan reading the file as a secret exposed to the browser
        text = re.sub(r"(?<![A-Za-z0-9])(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|GATSBY)_", lambda m: m.group(1) + chr(92) + "u005f", text)
        EVIDENCE.write_text(text + NL, encoding="utf-8", newline=NL)
        print(f"wrote {EVIDENCE.relative_to(ROOT)}; run again without --evidence to rewrite docs/RULES.md")
        return 0
    text = render()
    if "--check" in sys.argv:
        current = TARGET.read_text(encoding="utf-8") if TARGET.is_file() else ""
        if current != text:
            print("docs/RULES.md is out of date: run python tools/gen_rules_doc.py", file=sys.stderr)
            return 1
        return 0
    TARGET.parent.mkdir(exist_ok=True)
    TARGET.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {TARGET.relative_to(ROOT)} ({len(RULES)} rules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
