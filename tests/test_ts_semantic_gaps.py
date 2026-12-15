"""What the JavaScript/TypeScript engine gets right and wrong on the cases in ts_semantic_cases.py.

MISSES and FALSE_POSITIVES are known gaps. A change that closes one fails here: take the name out of the set.
"""
from __future__ import annotations

import pytest
from ts_semantic_cases import CASES, NEXT

from vibeaudit.scanner import Options, scan

MISSES = {
    "import default", "import namespace", "commonjs member", "tsconfig paths", "tsconfig extends", "workspace package",
    "barrel star", "barrel rename", "service instance", "service singleton", "nest injected service", "two service layers",
    "interface dispatch", "handler table", "callback argument", "function reference", "array callback", "promise then",
    "imported source", "tool through a wrapper", "sanitizer in name only", "nest guard", "nest global guard"}
FALSE_POSITIVES = {
    "imported sanitizer", "imported number cast", "express guard by body", "express guard alias", "express mount via barrel"}


def found(root, rule, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    res = scan(str(root), Options(offline=True, external="none", include_preview=True, min_severity="low", cache=False))
    assert res.meta["internal_errors"] == []
    return {(f.file, f.line) for f in res.findings if f.rule_id == rule}


@pytest.mark.parametrize("parser", ["regex", ""])
@pytest.mark.parametrize("name", CASES)
def test_case(tmp_path, monkeypatch, name, parser):
    if parser:
        monkeypatch.setenv("VIBEAUDIT_PARSER", parser)
    rule, common, vulnerable, safe = CASES[name]
    files = {**common, **vulnerable}
    hit = next((rel, n) for rel, text in files.items() for n, ln in enumerate(text.split("\n"), 1) if ln.endswith("// HIT"))
    assert (hit in found(tmp_path / "v", rule, files)) == (name not in MISSES)
    assert (not found(tmp_path / "s", rule, {**common, **safe})) == (name not in FALSE_POSITIVES)


EXEC = '''const express = require("express");
const { exec: run } = require("node:child_process");
const app = express();
app.get("/ping", (req, res) => {
  run("ping " + req.query.host, (e, out) => res.send(out));
});
'''


def test_a_renamed_exec_is_still_a_shell(tmp_path):
    assert ("server.js", 5) in found(tmp_path, "BE002", {"server.js": EXEC})


DOCS = '''const express = require("express");
const fs = require("fs");
const path = require("path");
const app = express();
function load(name) {
  return fs.readFileSync("docs/" + name);
}
app.get("/a", (req, res) => res.send(load(path.basename(req.query.f))));
'''


def test_a_caller_that_sanitizes_does_not_taint_the_helper(tmp_path):
    assert not found(tmp_path / "s", "BE006", {"server.js": DOCS})
    raw = DOCS + 'app.get("/b", (req, res) => res.send(load(req.query.f)));\n'
    assert ("server.js", 6) in found(tmp_path / "v", "BE006", {"server.js": raw})  # one raw caller is enough


MIDDLEWARE = '''import { NextResponse } from "next/server";
import { getSession } from "./lib/session";
export async function middleware(req) {
  const session = await getSession(req);
  if (!session%s) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}
'''
CLERK = 'import { clerkMiddleware } from "@clerk/nextjs/server";\nexport default clerkMiddleware();\n'


@pytest.mark.parametrize("middleware, flagged", [
    (MIDDLEWARE % "", False),
    (MIDDLEWARE % ' && req.nextUrl.pathname.startsWith("/dashboard")', True),  # /api goes through
    (CLERK, True),  # only reads the session
])
def test_next_middleware_counts_only_when_it_guards_every_path(tmp_path, middleware, flagged):
    rule, common, _vulnerable, _safe = CASES["next middleware"]
    assert bool(found(tmp_path, rule, {**NEXT, **common, "src/middleware.ts": middleware})) == flagged
