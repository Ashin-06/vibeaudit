"""Engine-level recall: raw-query sinks, project request helpers, loop propagation and query-builder clauses.
Each case has a vulnerable line that must fire and a fixed twin that must stay quiet."""
from vibeaudit.scanner import Options, scan


def found(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", min_severity="low", include_preview=True))
    return {(f.rule_id, f.file, f.line) for f in res.findings}


def test_python_raw_query_sinks(tmp_path):
    got = found(tmp_path, {"app.py": (
        "from fastapi import APIRouter, Body\nrouter = APIRouter()\n"
        "@router.post('/a')\nasync def a(p: dict = Body()):\n"
        "    sql = p['sql']\n"
        "    db_conn.query_ex(sql)\n"  # 6
        "@router.post('/b')\nasync def b(p: dict = Body()):\n"
        "    sql = p['sql']\n"
        "    if any(k in sql.lower() for k in ('copy', 'attach')):\n        return None\n"
        "    db_conn.query_ex(sql)\n"  # 12
        "@router.post('/c')\nasync def c(q: str):\n"
        "    return index.query(q)\n"  # 15: a vector index, not a database
    )})
    assert ("BE001", "app.py", 6) in got
    assert not {x for x in got if x[0] == "BE001" and x[2] in (12, 15)}


def test_php_db_wrappers_helpers_and_foreach(tmp_path):
    got = found(tmp_path, {
        "lib/helpers.php": ("<?php\nfunction post($k) { return Filter::value($k); }\n"
                            "class Filter { public static function value($k) { return $_POST[$k] ?? ''; } }\n"),
        "a.php": ("<?php\n$x = post('x');\n"
                  "DB()->fetch_row(\"SELECT * FROM t WHERE id = $x\");\n"  # 3
                  "$list = json_decode(post('l'), true);\n"
                  "foreach ($list as $q) {\n    $dbo->query($q);\n}\n"),  # 6
        "b.php": ("<?php\n$list = json_decode($_POST['l'], true);\n"
                  "foreach ($list as $q) {\n    if (!preg_match('/^ALTER TABLE \\w+$/', $q)) { exit; }\n"
                  "    $dbo->query($q);\n}\n"),  # 5: checked against a pattern first
    })
    assert {("BE001", "a.php", 3), ("BE001", "a.php", 6)} <= got
    assert ("BE001", "b.php", 5) not in got


def test_go_query_builder_clause(tmp_path):
    got = found(tmp_path, {"q.go": (
        "package q\n\nimport (\n\t\"fmt\"\n\t\"github.com/huandu/go-sqlbuilder\"\n)\n\n"
        "func a(p string) {\n\tsb := sqlbuilder.NewSelectBuilder()\n"
        "\tsb.Select(fmt.Sprintf(\"JSON_VALUE(x, '%s')\", p))\n"  # 10
        "\tsb.Select(fmt.Sprintf(\"%s.id\", table))\n}\n"  # 11: a formatted identifier
    )})
    assert ("GO004", "q.go", 10) in got
    assert ("GO004", "q.go", 11) not in got
