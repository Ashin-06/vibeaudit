"""Parser parity tests: compare tree-sitter vs VIBEAUDIT_PARSER=regex and verify mode/warning reporting."""
import json

import pytest

from vibeaudit import parse, report
from vibeaudit.scanner import Options, scan

needs_ts = pytest.mark.skipif(
    any(parse.parser(lang) is None for lang in ("go", "rust", "java", "js", "ts", "tsx")),
    reason="tree-sitter grammars (vibeaudit[parse]) are not installed",
)


def _scan_with_mode(tmp_path, files, parser_env: str, monkeypatch):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    if parser_env:
        monkeypatch.setenv("VIBEAUDIT_PARSER", parser_env)
    else:
        monkeypatch.delenv("VIBEAUDIT_PARSER", raising=False)
    parse.parser.cache_clear()
    try:
        res = scan(
            str(tmp_path),
            Options(offline=True, external="none", min_severity="low", include_preview=True, cache=False),
        )
        assert res.meta.get("internal_errors", []) == []
        return res
    finally:
        monkeypatch.delenv("VIBEAUDIT_PARSER", raising=False)
        parse.parser.cache_clear()


def test_regex_fallback_warnings_in_reports(tmp_path, monkeypatch):
    files = {
        "app.ts": (
            'import { exec } from "node:child_process";\n'
            "export function handler(req: { query: { cmd: string } }): void {\n"
            "  exec(`echo ${req.query.cmd}`);\n"
            "}\n"
        ),
        "main.go": (
            "package main\n"
            'import ("net/http"; "os/exec")\n'
            "func h(w http.ResponseWriter, r *http.Request) {\n"
            '    cmd := r.URL.Query().Get("c")\n'
            '    exec.Command("sh", "-c", cmd).Run()\n'
            "}\n"
        ),
    }
    rx_res = _scan_with_mode(tmp_path / "rx", files, "regex", monkeypatch)
    assert rx_res.meta["parser_modes"]["ts"] == "regex"
    assert rx_res.meta["parser_modes"]["go"] == "regex"
    warn_langs = {w["language"] for w in rx_res.meta["parser_warnings"]}
    assert {"go", "ts", "js", "tsx"} <= warn_langs

    txt = report.render_text(rx_res, False)
    assert "Parsers:" in txt and "regex fallback" in txt.lower()
    md = report.render_markdown(rx_res)
    assert "Parser mode notice (regex fallback)" in md
    html_out = report.render_html(rx_res)
    assert "Parser Mode Notice (Regex Fallback)" in html_out
    sarif = json.loads(report.render_sarif(rx_res))
    run_obj = sarif["runs"][0]
    assert run_obj["properties"]["parser_modes"]["go"] == "regex"
    assert run_obj["properties"]["parser_warnings"]
    assert any(
        n.get("descriptor", {}).get("id") == "vibeaudit.parserFallback"
        for n in run_obj["invocations"][0]["toolExecutionNotifications"]
    )
    js_doc = json.loads(report.render_json(rx_res))
    assert js_doc["meta"]["parser_warnings"]


@needs_ts
def test_parser_modes_and_warnings_in_reports(tmp_path, monkeypatch):
    files = {
        "app.ts": (
            'import { exec } from "node:child_process";\n'
            "export function handler(req: { query: { cmd: string } }): void {\n"
            "  exec(`echo ${req.query.cmd}`);\n"
            "}\n"
        ),
        "main.go": (
            "package main\n"
            'import ("net/http"; "os/exec")\n'
            "func h(w http.ResponseWriter, r *http.Request) {\n"
            '    cmd := r.URL.Query().Get("c")\n'
            '    exec.Command("sh", "-c", cmd).Run()\n'
            "}\n"
        ),
    }
    ts_res = _scan_with_mode(tmp_path / "ts", files, "", monkeypatch)
    assert ts_res.meta["parser_modes"]["ts"] == "tree-sitter"
    assert ts_res.meta["parser_modes"]["go"] == "tree-sitter"
    assert ts_res.meta["parser_warnings"] == []

    rx_res = _scan_with_mode(tmp_path / "rx", files, "regex", monkeypatch)
    assert rx_res.meta["parser_modes"]["ts"] == "regex"
    assert rx_res.meta["parser_modes"]["go"] == "regex"
    warn_langs = {w["language"] for w in rx_res.meta["parser_warnings"]}
    assert {"go", "ts", "js", "tsx"} <= warn_langs

    txt = report.render_text(rx_res, False)
    assert "Parsers:" in txt and "regex fallback" in txt.lower()
    md = report.render_markdown(rx_res)
    assert "Parser mode notice (regex fallback)" in md
    html_out = report.render_html(rx_res)
    assert "Parser Mode Notice (Regex Fallback)" in html_out
    sarif = json.loads(report.render_sarif(rx_res))
    run_obj = sarif["runs"][0]
    assert run_obj["properties"]["parser_modes"]["go"] == "regex"
    assert run_obj["properties"]["parser_warnings"]
    assert any(
        n.get("descriptor", {}).get("id") == "vibeaudit.parserFallback"
        for n in run_obj["invocations"][0]["toolExecutionNotifications"]
    )
    js_doc = json.loads(report.render_json(rx_res))
    assert js_doc["meta"]["parser_warnings"]


@needs_ts
def test_go_rust_java_js_ts_tsx_parity(tmp_path, monkeypatch):
    # Include idiomatic sinks plus multi-line/generic declarations across Go, Rust, Java, JS, TS, TSX.
    fixtures = {
        "main.go": (
            "package main\n"
            'import ("database/sql"; "net/http"; "os/exec")\n'
            "func runQuery(\n"
            "    db *sql.DB,\n"
            "    r *http.Request,\n"
            ") error {\n"
            '    name := r.URL.Query().Get("name")\n'
            '    _, err := db.Query("SELECT * FROM users WHERE name = \'" + name + "\'")\n'
            '    exec.Command("sh", "-c", name).Run()\n'
            "    return err\n"
            "}\n"
        ),
        "lib.rs": (
            "use std::process::Command;\n"
            "pub fn run_user_cmd<T: AsRef<str>>(input: T) {\n"
            '    Command::new("sh").arg("-c").arg(input.as_ref()).status().ok();\n'
            "}\n"
            "pub fn handler(req_cmd: String) {\n"
            "    run_user_cmd(req_cmd);\n"
            "}\n"
        ),
        "AppController.java": (
            "import org.springframework.web.bind.annotation.*;\n"
            "import java.sql.*;\n"
            "public class AppController {\n"
            '    @GetMapping("/u")\n'
            "    public void getUser(@RequestParam String id, Connection conn) throws Exception {\n"
            "        Statement st = conn.createStatement();\n"
            '        st.executeQuery("SELECT * FROM users WHERE id = \'" + id + "\'");\n'
            "    }\n"
            "}\n"
        ),
        "app.js": (
            'const express = require("express");\n'
            'const { exec } = require("node:child_process");\n'
            "const app = express();\n"
            "function handleShell(req, res) {\n"
            "  exec('id ' + req.query.user);\n"
            "  res.send('ok');\n"
            "}\n"
            "app.get('/shell', handleShell);\n"
        ),
        "typed.ts": (
            'import { exec } from "node:child_process";\n'
            "type HandlerResult = { ok: boolean; out?: string };\n"
            "export const runTyped = async (req: { query: { cmd: string } }): Promise<HandlerResult> => {\n"
            "  exec(`echo ${req.query.cmd}`);\n"
            "  return { ok: true };\n"
            "};\n"
        ),
        "widget.tsx": (
            "import React from 'react';\n"
            "export function PreviewCard({ htmlContent }: { htmlContent: string }) {\n"
            "  return <div dangerouslySetInnerHTML={{ __html: htmlContent }} />;\n"
            "}\n"
        ),
    }

    ts_res = _scan_with_mode(tmp_path / "ts", fixtures, "", monkeypatch)
    rx_res = _scan_with_mode(tmp_path / "rx", fixtures, "regex", monkeypatch)

    ts_rules = {(f.file, f.rule_id) for f in ts_res.findings}
    rx_rules = {(f.file, f.rule_id) for f in rx_res.findings}

    # Verify core detections in tree-sitter mode across all 5 grammar families.
    assert ("main.go", "BE001") in ts_rules
    assert ("main.go", "BE002") in ts_rules
    assert ("AppController.java", "BE001") in ts_rules
    assert ("app.js", "BE002") in ts_rules
    assert ("typed.ts", "BE002") in ts_rules
    assert ("widget.tsx", "FE001") in ts_rules

    # Every production rule detected in regex mode must also be caught under tree-sitter (tree-sitter >= regex).
    assert rx_rules <= ts_rules

    # Tree-sitter indexes Rust generic functions and Go multiline signatures cleanly via parse.functions.
    go_funcs = parse.functions("go", fixtures["main.go"])
    rs_funcs = parse.functions("rust", fixtures["lib.rs"])
    java_funcs = parse.functions("java", fixtures["AppController.java"])
    js_funcs = parse.js_functions("js", fixtures["app.js"])
    ts_funcs = parse.js_functions("ts", fixtures["typed.ts"])
    tsx_funcs = parse.js_functions("tsx", fixtures["widget.tsx"])
    assert go_funcs is not None and any(f[0] == "runQuery" for f in go_funcs)
    assert rs_funcs is not None and any(f[0] == "run_user_cmd" for f in rs_funcs)
    assert java_funcs is not None and any(f[0] == "getUser" for f in java_funcs)
    assert js_funcs is not None and len(js_funcs) >= 1
    assert ts_funcs is not None and any(f[0] == "runTyped" for f in ts_funcs)
    assert tsx_funcs is not None and any(f[0] == "PreviewCard" for f in tsx_funcs)


@needs_ts
def test_cross_language_taint_routes_and_python_invariance_parity(tmp_path, monkeypatch):
    """Verify equivalent taint detection (BE001/BE002/BE006), route discovery, and Python AST invariance across modes."""
    fixtures = {
        "py_app.py": (
            "from flask import Flask, request\n"
            "import subprocess\n"
            "app = Flask(__name__)\n"
            "@app.route('/run', methods=['POST'])\n"
            "def run_ep():\n"
            "    cmd = request.form.get('cmd', '')\n"
            "    db.session.delete(cmd)\n"
            "    db.session.commit()\n"
            "    subprocess.run(cmd, shell=True)\n"
            "    return 'ok'\n"
        ),
        "express_routes.ts": (
            'import express from "express";\n'
            'import fs from "node:fs";\n'
            "import path from 'node:path';\n"
            "const app = express();\n"
            "app.post('/api/read', (req, res) => {\n"
            "  const target = req.body.file;\n"
            "  const data = fs.readFileSync(path.join('/srv/data', target), 'utf8');\n"
            "  db.delete(data);\n"
            "  res.send(data);\n"
            "});\n"
        ),
        "go_server.go": (
            "package main\n"
            'import ("net/http"; "os"; "path/filepath")\n'
            "func readUpload(w http.ResponseWriter, r *http.Request) {\n"
            '    name := r.URL.Query().Get("f")\n'
            '    b, _ := os.ReadFile(filepath.Join("/var/app", name))\n'
            "    w.Write(b)\n"
            "}\n"
            "func main() {\n"
            '    http.HandleFunc("/upload", readUpload)\n'
            "}\n"
        ),
        "rust_mod.rs": (
            "use std::fs;\n"
            "pub fn load_item(user_path: &str) -> String {\n"
            '    let p = format!("/var/data/{}", user_path);\n'
            "    fs::read_to_string(p).unwrap_or_default()\n"
            "}\n"
        ),
        "OrderController.java": (
            "import org.springframework.web.bind.annotation.*;\n"
            "@RestController\n"
            "public class OrderController {\n"
            '    @PostMapping("/orders")\n'
            "    public String createOrder(@RequestParam String item) {\n"
            "        return item;\n"
            "    }\n"
            "}\n"
        ),
    }

    ts_res = _scan_with_mode(tmp_path / "ts", fixtures, "", monkeypatch)
    rx_res = _scan_with_mode(tmp_path / "rx", fixtures, "regex", monkeypatch)

    # Python AST scanning must be strictly invariant to VIBEAUDIT_PARSER=regex.
    py_ts = {(f.rule_id, f.line) for f in ts_res.findings if f.file == "py_app.py"}
    py_rx = {(f.rule_id, f.line) for f in rx_res.findings if f.file == "py_app.py"}
    assert py_ts == py_rx and any(r == "BE002" for r, _ in py_ts) and any(r == "AUTH001" for r, _ in py_ts)

    # Route discovery matches between tree-sitter and regex modes for JS/TS (and Express unauthenticated route is caught).
    ts_route_keys = {(r.file, r.path, tuple(r.methods), r.has_auth) for r in ts_res.routes}
    rx_route_keys = {(r.file, r.path, tuple(r.methods), r.has_auth) for r in rx_res.routes}
    assert ts_route_keys == rx_route_keys
    assert ("express_routes.ts", "/api/read", ("POST",), False) in ts_route_keys

    # Core taint & auth findings present in both modes across languages.
    ts_pairs = {(f.file, f.rule_id) for f in ts_res.findings}
    rx_pairs = {(f.file, f.rule_id) for f in rx_res.findings}
    for expected in (
        ("express_routes.ts", "BE006"),
        ("express_routes.ts", "AUTH001"),
        ("go_server.go", "BE006"),
        ("OrderController.java", "JAVA001"),
    ):
        assert expected in ts_pairs, f"missing {expected} in tree-sitter mode"
        assert expected in rx_pairs, f"missing {expected} in regex mode"

    # Non-trivial regex detections must remain a subset of tree-sitter detections.
    assert rx_pairs <= ts_pairs

    # Regex fallback warnings are emitted for all non-Python languages present in fallback mode.
    assert ts_res.meta["parser_warnings"] == []
    warn_langs = {w["language"] for w in rx_res.meta["parser_warnings"]}
    assert {"go", "rust", "java", "ts"} <= warn_langs
