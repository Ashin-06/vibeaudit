"""The speed-ups must not change what a scan finds.

Shared parse trees and node lists (files.py_tree, files.walk), the cached line split behind files.source_segment
and the literal prefilter in guard.finditer are switched off here, and every fixture must give the same findings
with and without them. The prefilter is also checked on its own: for every regex in the package, a text it
rules out never matches.
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

from helpers import FIXTURES, materialize
from vibeaudit import files, guard
from vibeaudit.scanner import Options, scan

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_APPS = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()) + \
    sorted("seeded/" + p.name for p in (ROOT / "benchmark" / "seeded").iterdir() if p.is_dir())


def _findings(root: Path):
    res = scan(str(root), Options(offline=True, external="none", feedback=False, cache=False, include_preview=True))
    return sorted((f.rule_id, f.file, f.line, f.severity, f.message) for f in res.findings)


def _fresh_tree(sf):
    tree = ast.parse(sf.text or "", filename=sf.rel)
    sf.cache["ast"] = tree  # what the analyzers did before: the first parse is kept for the cache-only readers
    return tree


def _without_shortcuts(monkeypatch) -> None:
    swaps = {files.walk: ast.walk, files.py_tree: _fresh_tree, files.source_segment: ast.get_source_segment}
    for name, mod in list(sys.modules.items()):
        if name.startswith("vibeaudit"):
            for attr, value in list(vars(mod).items()):
                if callable(value) and value in swaps:
                    monkeypatch.setattr(mod, attr, swaps[value])
    monkeypatch.setattr(guard, "required_literals", lambda pattern, flags: None)
    from vibeaudit import ctlscan, pyscan

    assert pyscan.walk is ast.walk and pyscan.py_tree is _fresh_tree and ctlscan.source_segment is ast.get_source_segment


@pytest.mark.parametrize("name", FIXTURE_APPS)
def test_same_findings_without_the_shortcuts(name, tmp_path, monkeypatch):
    src = ROOT / "benchmark" / name if name.startswith("seeded/") else None
    root = materialize(name.split("/")[-1], tmp_path / "app", src)
    fast = _findings(root)
    _without_shortcuts(monkeypatch)
    assert _findings(root) == fast


def _package_patterns():
    seen = {}
    for name, mod in list(sys.modules.items()):
        if not name.startswith("vibeaudit"):
            continue
        for value in vars(mod).values():
            items = value if isinstance(value, (list, tuple)) else [value]
            for item in items:
                rx = item[-1] if isinstance(item, tuple) and item else item
                if isinstance(rx, re.Pattern) and isinstance(rx.pattern, str):
                    seen[(rx.pattern, rx.flags)] = rx
    return list(seen.values())


def test_prefilter_never_rules_out_a_matching_text():
    import vibeaudit.scanner  # noqa: F401 - loads every analyzer module and its patterns

    texts = [p.read_text(encoding="utf-8", errors="replace") for p in (ROOT / "src" / "vibeaudit").glob("*.py")]
    texts += [p.read_text(encoding="utf-8", errors="replace") for p in FIXTURES.rglob("*") if p.is_file()]
    texts += ["SECRET_KEY = 'x'", "sk-proj-", "\u017fecret_key", "K\u212a", "AKIA", "aws_secret_access_key"]
    patterns = _package_patterns()
    assert len(patterns) > 300
    checked = 0
    for rx in patterns:
        lits = guard.required_literals(rx.pattern, rx.flags)
        if lits is None:
            continue
        for text in texts:
            if guard._absent(lits, text):
                checked += 1
                assert rx.search(text) is None, (rx.pattern, lits)
    assert checked > 1000


@pytest.mark.parametrize("pattern,expected", [
    (r"\bsk-or-v1-[a-f0-9]{64}\b", ("sk-or-v1-",)),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", ("AKIA", "ASIA")),
    (r"(?i)\bredact", ("", "redact")),
    (r"(?:abc)?def", ("def",)),  # the optional part is not required, the rest is
    (r"\w+(?:secret|token)\b", ("secret", "token")),  # required somewhere, not at the start
    (r"x(?:abc)+", ("abc",)),
    (r"x(?:abc)*", None),
    (r"a+bc", None),
    (r"(abc|de)", None),  # a literal shorter than 3 characters is not worth a check
    (r"(?i:abc)de", None),  # a case-insensitive group is not compared as written
])
def test_required_literals(pattern, expected):
    assert guard.required_literals(pattern, 0) == expected


def test_case_insensitive_prefilter_leaves_non_ascii_text_to_the_regex():
    rx = re.compile(r"(?i)secret_key")
    lits = guard.required_literals(rx.pattern, rx.flags)
    assert not guard._absent(lits, "\u017fecret_key")  # the long s folds to s: only the regex can tell
    assert rx.search("\u017fecret_key")
    assert guard._absent(lits, "nothing here")


def test_a_file_over_its_time_budget_is_unknown_surface(tmp_path, monkeypatch):
    from vibeaudit.pyscan import PyScanner

    def over_budget(self, sf, tree):
        raise guard.FileTimeout()

    monkeypatch.setattr(PyScanner, "_check_file", over_budget)
    (tmp_path / "app.py").write_text("def f(x):\n    return x\n")
    (tmp_path / "ok.js").write_text("export const f = (x) => x;\n")
    res = scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False))
    surface = res.meta["coverage"]["unknown_surface"]
    assert surface["files"] == [{"file": "app.py", "reason": "timed_out"}]


def test_a_file_step_inside_a_long_project_step_has_its_own_budget(monkeypatch):
    g = guard.Guard()
    g.reset(30)
    clock = [0.0]
    monkeypatch.setattr(guard.time, "monotonic", lambda: clock[0])
    ran = []

    def file_step():
        g.tick()
        ran.append("file")

    def project_step():
        clock[0] = 100.0  # the project-wide step has used its own budget
        g.run("a.py", "file check", file_step)
        g.tick()

    g.run("<project>", "project check", project_step)
    assert ran == ["file"]
    assert g.skipped == ["<project>: project check took longer than 30s and was stopped"]


def test_project_wide_steps_get_a_budget_that_grows_with_the_repository(monkeypatch):
    g = guard.Guard()
    g.reset(30)
    g.scale_to(5000)
    clock = [0.0]
    monkeypatch.setattr(guard.time, "monotonic", lambda: clock[0])

    def project_step():
        clock[0] = 200.0  # past 30 s, within 30 s * 5000 / 500
        g.tick()

    g.run("<project>", "project check", project_step)
    assert g.skipped == []


# ---------------------------------------------------------------- lookups that replaced one regex per name
TRICKY = ["$foo", "$$foo", "$foo_bar", "$foo\u00e9", "{$foo}", "$foo->x", "$this->foo", "x$foo;", "$fo", "foo",
          "GETPOST('a')", "GETPOST  (", "$x->GETPOST(", "Obj::GETPOST(", "\\GETPOST(", "myGETPOST(", "_GETPOST(",
          "$GETPOST(", "getpost(", "ask(", "obj.ask(", "a$b(", "$ask(", "ask.llm(", "x.ask.llm (", "ask2("]
TEXTS = [" ".join(TRICKY[i:i + 3]) for i in range(len(TRICKY))] + TRICKY


@pytest.mark.parametrize("names", [{"$foo"}, {"$fo", "$foo_bar"}, {"foo", "$foo"}, {"$foo[0]", "$x"}, {"$foo\u00e9"}])
def test_php_mentions_matches_a_regex_per_name(names):
    from vibeaudit.phpscan import _mentions
    for text in TEXTS:
        want = any(re.search(re.escape(nm) + r"\b", text) for nm in names)
        assert _mentions(text, names) == want, (text, names)


@pytest.mark.parametrize("names", [set(), {"GETPOST"}, {"GETPOST", "getpost", "ask"}, {"_GETPOST", "foo"}])
def test_php_request_helpers_match_the_alternation_they_replaced(names):
    from vibeaudit.phpscan import SOURCE, _Sources
    ref = re.compile(SOURCE.pattern + (r"|(?<![\w$>:\\])(?:%s)\s*\(" % "|".join(map(re.escape, sorted(names))) if names else ""))
    for text in TEXTS + ["$_GET['a']", "$request->input('x')"]:
        assert _Sources(names).search(text) == bool(ref.search(text)), (text, names)


@pytest.mark.parametrize("names", [{"ask"}, {"ask", "ask.llm"}, {"a$b", "ask2"}, {"x.ask.llm"}])
def test_js_llm_call_pattern_matches_a_search_per_name(names):
    from vibeaudit.jsscan import _llm_call_re
    for text in TEXTS:
        want = any(re.search(r"(?<![\w$])" + re.escape(n) + r"\s*\(", text) for n in names)
        assert bool(_llm_call_re(frozenset(names)).search(text)) == want, (text, names)


HELPERS_APP = {
    "lib/filter.php": """<?php
class Filter {
    public static function value($k, $how) { return $_POST[$k]; }
    public static function wrap($k) { return self::value($k, 'post'); }
    public static function flag($k) { return isset($_GET[$k]); }
}
class Other {
    public static function viaSelf($k) { return self::value($k, 'x'); }
    public static function viaName($k) { return Filter::wrap($k); }
    public static function named($k) { return Nope::value($k); }
}
function post($k) { return Filter::value($k, 'post'); }
function post2($k) { return post($k); }
function post3($k) { return post2($k); }
function post4($k) { return post3($k); }
function post5($k) { return post4($k); }
function safe($k) { return intval(post($k)); }
function mypost($k) { return $k; }
""",
}


def _old_source_helpers(s):
    """The fixpoint as it was: one regex per known helper over every candidate body, in every round."""
    from vibeaudit.phpscan import SANITIZED, SOURCE, _clean
    defs = []
    for name, lst in s.funcs.items():
        for f, a, _po, pc, b in lst:
            v = f.cache.get("php_views")
            if v is None or name.startswith("__"):
                continue
            cls = next((c for c, (cf, ca, cb) in s.classes.items() if cf is f and ca < a < cb), None)
            defs.append((name, cls, v.code[pc:b], v.bare[pc:b]))
    found = set()
    for _ in range(4):
        calls = [re.compile(r"(?<![\w$>:\\])%s\s*\(" % re.escape(n)) if c is None else
                 re.compile(r"(?:\bself|\bstatic|\b%s)\s*::\s*%s\s*\(" % (re.escape(c), re.escape(n))) for n, c in found]
        grew = False
        for name, cls, code, bare in defs:
            if (name, cls) in found:
                continue
            rets = [code[m.end():bare.find(";", m.end())] for m in re.finditer(r"\breturn\b", bare) if bare.find(";", m.end()) > 0]
            rets = [r for r in rets if r.strip() and not _clean(r) and not SANITIZED.match(r)
                    and not re.match(r"\s*(?:!|\(\s*(?:bool|int|float)\s*\)|(?:isset|empty|is_\w+|in_array|array_key_exists|count|strlen)\s*\(|(?:true|false|null)\b)", r, re.I)]
            if rets and (SOURCE.search(code) or any(c.search(bare) for c in calls)):
                found.add((name, cls))
                grew = True
        if not grew:
            break
    return {n for n, c in found if c is None}


def test_php_request_helper_fixpoint_finds_what_the_regex_version_found(tmp_path):
    from vibeaudit.files import Project
    from vibeaudit.phpscan import PhpScanner
    for rel, text in HELPERS_APP.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    s = PhpScanner(Project(tmp_path, [], 2_000_000), lambda *a, **k: None)
    s.files = [f for f in s.p.files if f.rel.endswith(".php")]
    for sf in s.files:
        s._load(sf)
    want = _old_source_helpers(s)
    s._source_helpers()
    assert s.src.names == want
    assert {"post", "post2", "post3"} <= want and "mypost" not in want and "safe" not in want
