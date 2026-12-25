"""Paired TP/no-FP tests for Pass 6 precision and hardening upgrades."""
from __future__ import annotations

from pathlib import Path

from vibeaudit.scanner import Options, scan


def _scan_rules(root: Path, *rule_ids: str) -> list[tuple[str, int, str]]:
    res = scan(
        str(root),
        Options(offline=True, external="none", feedback=False, cache=False, min_severity="low", include_preview=True),
    )
    want = set(rule_ids)
    return sorted((f.file, f.line, f.rule_id) for f in res.findings if not want or f.rule_id in want)


def test_sec003_metrics_docs_dav_algolia_twig_vs_real_secret(tmp_path: Path) -> None:
    (tmp_path / "metrics.py").write_text(
        'cfg = {\n'
        '    "prompt_tokens_per_sec": "sum(rate(gen_ai_usage_input_tokens_total[5m]))",\n'
        '    "api_key": "rK8xPz2mN9qL4wV7yT1cB5jF3hD6gS0a",\n'
        '}\n',
        encoding="utf-8",
    )
    (tmp_path / "nav.toml").write_text(
        'items = [\n'
        '  {"Default Usernames & Passwords" = "ADVANCED/DEFAULT-USERNAMES-PASSWORDS.md"},\n'
        ']\n',
        encoding="utf-8",
    )
    (tmp_path / "dav.py").write_text(
        'PRECONDITION_CODE_MissingLockToken = "{DAV:}lock-token-submitted"\n',
        encoding="utf-8",
    )
    (tmp_path / "config.mts").write_text(
        "export default {\n"
        "  algolia: {\n"
        "    appId: '2EQKL1O1UU',\n"
        "    apiKey: 'e9d7b5be73f29af4030535a726ec7196',\n"
        "    indexName: 'docs',\n"
        "  },\n"
        "};\n",
        encoding="utf-8",
    )
    (tmp_path / "howto.html.twig").write_text(
        '<pre><code>{"access_token": "ZWFjNjA3ZWMwYWVmYzRkYTBlMmQ3NTllYmVhOGJiZDE0ZTg1"}</code></pre>\n',
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "SEC003")
    assert not any(f == "metrics.py" and ln == 2 for f, ln, _ in hits)
    assert any(f == "metrics.py" and ln == 3 for f, ln, _ in hits)
    assert not any(f == "nav.toml" for f, _, _ in hits)
    assert not any(f == "dav.py" for f, _, _ in hits)
    assert not any(f == "config.mts" for f, _, _ in hits)
    assert not any(f == "howto.html.twig" for f, _, _ in hits)


def test_fe001_js_safe_patterns_vs_unsanitized_html(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        "export function render(el, added, header, btn, watched, items, userInput) {\n"
        "  btn.innerHTML = watched ? '&#10003; Unwatch' : 'Watch';\n"
        "  added.innerHTML = header.innerHTML;\n"
        "  el.innerHTML = header.innerHTML.replace(/<br\\s*\\/?>/gi, '\\n');\n"
        "  var rh = '';\n"
        "  items.forEach((r) => { rh += '<span>' + escapeHtml(r.name) + '</span>'; });\n"
        "  el.innerHTML = rh;\n"
        "  var bad = '<div>';\n"
        "  bad += userInput;\n"
        "  el.innerHTML = bad;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "Terms.vue").write_text(
        "<template>\n"
        "  <div v-html=\"$t('agree', { terms: terms() })\"></div>\n"
        "  <div v-html=\"rawHtml\"></div>\n"
        "</template>\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "FE001")
    app_lines = [ln for f, ln, _ in hits if f == "app.js"]
    vue_lines = [ln for f, ln, _ in hits if f == "Terms.vue"]
    assert 2 not in app_lines
    assert 3 not in app_lines
    assert 4 not in app_lines
    assert 7 not in app_lines
    assert 10 in app_lines
    assert 2 not in vue_lines
    assert 3 in vue_lines


def test_fe001_blade_php_static_vars_vs_dynamic(tmp_path: Path) -> None:
    (tmp_path / "modal.blade.php").write_text(
        "@php\n"
        "    $onsubmit = $flag ? ' onsubmit=\"return false\"' : '';\n"
        "    $dyn = request('x');\n"
        "@endphp\n"
        "<form{!! $onsubmit !!}>{!! $dyn !!}</form>\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "FE001")
    assert any(f == "modal.blade.php" and ln == 5 for f, ln, _ in hits)
    (tmp_path / "safe.blade.php").write_text(
        "@php\n"
        "    $onsubmit = $flag ? ' onsubmit=\"return false\"' : '';\n"
        "@endphp\n"
        "<form{!! $onsubmit !!}></form>\n",
        encoding="utf-8",
    )
    hits2 = _scan_rules(tmp_path, "FE001")
    assert not any(f == "safe.blade.php" for f, _, _ in hits2)


def test_qa003_ignore_json_parse_cleanup_vs_real_empty_catch(tmp_path: Path) -> None:
    (tmp_path / "util.js").write_text(
        "export async function run(t, input, directory, archive, api) {\n"
        "  try { input.setSelectionRange(0, 1); } catch (ignore) {}\n"
        "  try { const body = JSON.parse(t); msg = body.message; } catch (e) {}\n"
        "  try { await fetch('/api'); } catch (e) {}\n"
        "  await directory?.removeEntry(archive).catch(() => {});\n"
        "  try { work(); } catch (err) { await api.reset().catch(() => {}); }\n"
        "  fetch('/api/save').catch(() => {});\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "QA003")
    lines = [ln for _, ln, _ in hits]
    assert 2 not in lines
    assert 3 not in lines
    assert 4 in lines
    assert 5 not in lines
    assert 6 not in lines
    assert 7 in lines


def test_be005_axios_config_url_vs_tainted_url(tmp_path: Path) -> None:
    (tmp_path / "client.js").write_text(
        "const express = require('express');\n"
        "const axios = require('axios');\n"
        "const app = express();\n"
        "app.post('/a', (req, res) => {\n"
        "  const opts = { url: 'https://sentry.io/api', method: 'POST', data: req.body };\n"
        "  return axios(opts);\n"
        "});\n"
        "app.post('/b', (req, res) => {\n"
        "  const bad = { url: req.body.url, method: 'GET' };\n"
        "  return axios(bad);\n"
        "});\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE005")
    lines = [ln for _, ln, _ in hits]
    assert 6 not in lines
    assert 10 in lines


def test_be006_php_router_and_uploaded_temp_file_vs_raw(tmp_path: Path) -> None:
    (tmp_path / "server.php").write_text(
        "<?php\n"
        "$uri = urldecode(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH));\n"
        "if ($uri !== '/' && file_exists(__DIR__.$uri)) {\n"
        "    return false;\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "UploadController.php").write_text(
        "<?php\n"
        "class UploadController {\n"
        "    public function store($request) {\n"
        "        $image = $request->file('avatar');\n"
        "        $bytes = file_get_contents($image);\n"
        "        $bad = file_get_contents($request->input('path'));\n"
        "        return $bytes . $bad;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE006")
    assert not any(f == "server.php" for f, _, _ in hits)
    up_lines = [ln for f, ln, _ in hits if f == "UploadController.php"]
    assert 5 not in up_lines
    assert 6 in up_lines


def test_be006_rust_safe_path_helper_vs_raw_join(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.rs").write_text(
        "use actix_web::{get, web, HttpResponse};\n"
        "use std::fs;\n"
        "fn safe_join(base: &str, name: &str) -> Result<String, ()> {\n"
        "    if name.contains('/') || name.contains(\"..\") { return Err(()); }\n"
        "    Ok(format!(\"{base}/{name}\"))\n"
        "}\n"
        "#[get(\"/safe/{file}\")]\n"
        "async fn safe_dl(file: web::Path<String>) -> HttpResponse {\n"
        "    let p = safe_join(\"/uploads\", &file).unwrap();\n"
        "    let _ = fs::read(p);\n"
        "    HttpResponse::Ok().finish()\n"
        "}\n"
        "#[get(\"/raw/{file}\")]\n"
        "async fn raw_dl(file: web::Path<String>) -> HttpResponse {\n"
        "    let p = format!(\"/uploads/{}\", &*file);\n"
        "    let _ = fs::read(p);\n"
        "    HttpResponse::Ok().finish()\n"
        "}\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "BE006")
    lines = [ln for _, ln, _ in hits]
    assert 10 not in lines
    assert 16 in lines


def test_ui003_vue_v_bind_attrs_vs_bare_input(tmp_path: Path) -> None:
    (tmp_path / "CheckBox.vue").write_text(
        "<template>\n"
        '  <input type="checkbox" v-bind="$attrs" />\n'
        '  <input type="text" />\n'
        "</template>\n",
        encoding="utf-8",
    )
    hits = _scan_rules(tmp_path, "UI003")
    lines = [ln for _, ln, _ in hits]
    assert 2 not in lines
    assert 3 in lines


def test_auth003_ownership_evidence_authorize_filter_and_getapikey(tmp_path: Path) -> None:
    from vibeaudit import heuristics as H

    assert H.OWNERSHIP_EVIDENCE.search("before_action :authorize_like")
    assert H.OWNERSHIP_EVIDENCE.search("EndpointContext.getProcessData().getApikey()")
    assert not H.OWNERSHIP_EVIDENCE.search("def show; @doc = Doc.find(params[:id]); end")
