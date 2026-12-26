"""Permanent AST security invariants and regression tests for bounded I/O, depth-safe parsing, and init confinement."""
from __future__ import annotations

import ast
import gzip
import hashlib
import os
from pathlib import Path

import pytest

from vibeaudit import attest, bundle, cli, deps, init, mcp_server, policy, probe, runtime, store, updater, verify
from vibeaudit.exploit import ExploitError

SRC_DIR = Path(__file__).resolve().parent.parent / "src" / "vibeaudit"
FORBIDDEN_CALLS = frozenset({
    "urllib.request.urlopen",
    "urlopen",
    "gzip.decompress",
    "os.system",
    "eval",
    "exec",
    "pickle.load",
    "pickle.loads",
    "yaml.load",
    "yaml.unsafe_load",
    "marshal.loads",
})


def _full_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parts = [node.attr]
        cur: ast.AST = node.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def test_no_forbidden_primitives_in_src():
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _full_call_name(node.func)
                if name in FORBIDDEN_CALLS:
                    violations.append(f"{path.name}:{node.lineno}: forbidden call `{name}`")
    assert violations == []


def test_no_raw_json_or_toml_loads_outside_store():
    raw_loaders = frozenset({"json.loads", "json.load", "tomllib.loads", "tomllib.load"})
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        if path.name == "store.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _full_call_name(node.func)
                if name in raw_loaders:
                    violations.append(f"{path.name}:{node.lineno}: raw loader `{name}` (use store.loads_json/loads_toml)")
    assert violations == []


def test_no_subprocess_run_without_timeout():
    bounded_calls = frozenset({
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
    })
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _full_call_name(node.func)
                if name in bounded_calls and not any(k.arg == "timeout" for k in node.keywords):
                    violations.append(f"{path.name}:{node.lineno}: `{name}` without explicit timeout=")
    assert violations == []


def test_no_shell_true_or_unsafe_xml_or_unverified_ssl():
    unsafe_xml = frozenset({
        "ET.parse", "ET.fromstring",
        "ElementTree.parse", "ElementTree.fromstring",
        "minidom.parse", "minidom.parseString",
        "pulldom.parse", "pulldom.parseString",
        "xml.sax.parse", "xml.sax.parseString",
    })
    ssl_allow = frozenset({"probe.py", "exploit.py"})
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _full_call_name(node.func)
            if name in unsafe_xml:
                violations.append(f"{path.name}:{node.lineno}: unsafe XML parser `{name}`")
            if name == "ssl._create_unverified_context" and path.name not in ssl_allow:
                violations.append(f"{path.name}:{node.lineno}: unexpected `{name}` outside loopback probers")
            if name.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        violations.append(f"{path.name}:{node.lineno}: forbidden shell=True in `{name}`")
    assert violations == []


def test_no_raw_write_text_or_bytes_in_src():
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("write_text", "write_bytes"):
                violations.append(f"{path.name}:{node.lineno}: raw `{node.func.attr}` (use write_atomic / write_atomic_confined)")
    assert violations == []


def test_no_raw_open_write_outside_store():
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        if path.name == "store.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            if not ((isinstance(fn, ast.Name) and fn.id == "open") or (isinstance(fn, ast.Attribute) and fn.attr == "open")):
                continue
            mode = None
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                mode = node.args[1].value
            for kw in node.keywords:
                if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    mode = kw.value.value
            if mode and any(ch in mode for ch in "wax+"):
                violations.append(f"{path.name}:{node.lineno}: raw open with mode={mode!r} outside store.py")
    assert violations == []


def test_no_tempfile_mktemp():
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "mktemp":
                violations.append(f"{path.name}:{node.lineno}: forbidden tempfile.mktemp()")
    assert violations == []


def test_all_subprocess_calls_have_bounded_timeout_and_no_shell_true():
    timed_calls = frozenset({"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output"})
    popen_allow = frozenset({"proctree.py", "store.py"})
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _full_call_name(node.func)
            if name in timed_calls:
                has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
                if not has_timeout:
                    violations.append(f"{path.name}:{node.lineno}: `{name}` missing explicit timeout=")
            if name == "subprocess.Popen" and path.name not in popen_allow:
                violations.append(f"{path.name}:{node.lineno}: unexpected `{name}` outside proctree.py/store.py")
            if name.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        violations.append(f"{path.name}:{node.lineno}: forbidden shell=True in `{name}`")
    assert violations == []


def test_all_network_openers_specify_timeout():
    net_calls = frozenset({
        "open_safe_https",
        "open_no_redirect",
        "http.client.HTTPConnection",
        "http.client.HTTPSConnection",
    })
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _full_call_name(node.func)
            if name in net_calls and not any(kw.arg == "timeout" for kw in node.keywords):
                violations.append(f"{path.name}:{node.lineno}: `{name}` missing explicit timeout=")
    assert violations == []


def test_no_direct_urllib_build_opener_outside_store():
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        if path.name == "store.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _full_call_name(node.func) == "urllib.request.build_opener":
                violations.append(f"{path.name}:{node.lineno}: direct urllib.request.build_opener outside store.py")
    assert violations == []


def test_no_unbounded_zero_arg_read_in_src():
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "read"
                and not node.args
                and not node.keywords
            ):
                violations.append(f"{path.name}:{node.lineno}: unbounded zero-arg .read()")
    assert violations == []


def test_sha256_file_streams_multichunk(tmp_path):
    payload = os.urandom(150_000)
    target = tmp_path / "blob.bin"
    target.write_bytes(payload)
    assert store.sha256_file(target) == hashlib.sha256(payload).hexdigest()


def test_deps_load_popular_rejects_gzip_bomb(tmp_path, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(tmp_path))
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True)
    # Build >1000 valid identifiers compressed cleanly so _valid_top passes, then shrink decompression cap.
    names = "\n".join(f"pkg{i:04d}" for i in range(1100)).encode("utf-8")
    (data_dir / "pypi_top.txt.gz").write_bytes(gzip.compress(names))
    monkeypatch.setattr(updater, "MAX_UNCOMPRESSED_TOP", 256)
    with pytest.raises(ValueError, match="size limit"):
        deps._load_popular("pypi_top.txt.gz")


def test_bundle_load_index_handles_oversized_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_CACHE_DIR", str(tmp_path))
    monkeypatch.setattr(bundle, "_LOADED", {})
    idx_path = bundle.index_path("PyPI")
    idx_path.parent.mkdir(parents=True, exist_ok=True)
    idx_path.write_bytes(gzip.compress(b'{"format":1,"packages":{}}'))
    monkeypatch.setattr(bundle, "MAX_INDEX", 16)
    assert bundle.load_index("PyPI") is None


def test_init_confines_targets_and_refuses_symlinks(tmp_path, monkeypatch):
    repo = tmp_path / "proj"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")

    # Simulate symlink/confinement refusal identically on POSIX and non-admin Windows.
    monkeypatch.setattr(
        init,
        "verify_confined_path",
        lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("symlink")),
    )
    res = init.run(repo, ci="none", hook=True)
    assert res["created"] == []
    assert any(s["reason"] == "refused symlink or path outside project root" for s in res["skipped"])
    assert not (repo / ".vibeaudit.toml").exists()

    monkeypatch.undo()
    ok = init.run(repo, ci="none", hook=True)
    assert ".vibeaudit.toml" in ok["created"]
    assert (repo / ".vibeaudit.toml").is_file()


def test_cli_attest_and_policy_reject_oversized_or_deep_json(tmp_path, monkeypatch):
    deep = ("[" * 600) + "0" + ("]" * 600)
    deep_file = tmp_path / "deep.json"
    deep_file.write_text(deep, encoding="utf-8")
    assert cli.main(["attest", "verify", str(deep_file), "--allow-unsigned"]) == 2
    assert cli.main(["policy", "check", str(deep_file), "--policy", str(tmp_path / "missing.toml")]) == 2

    pol = tmp_path / ".vibeaudit-policy.toml"
    pol.write_text("min_coverage = 90\n", encoding="utf-8")
    assert cli.main(["policy", "check", str(deep_file), "--policy", str(pol)]) == 2

    big_att = tmp_path / "big.intoto.json"
    big_att.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(attest, "MAX_ATTESTATION_BYTES", 0)
    assert cli.main(["attest", "verify", str(big_att), "--allow-unsigned"]) == 2

    # policy.load rejects TOML > 1 MB
    huge_pol = tmp_path / "huge.toml"
    huge_pol.write_bytes(b"min_coverage = 10\n" + b"# " + b"x" * (1024 * 1024 + 32))
    with pytest.raises(cli.ConfigError, match="cannot read TOML"):
        policy.load(huge_pol)


def test_probe_mcp_and_verify_handle_deep_json_safely(tmp_path):
    deep = ("[" * 600) + "0" + ("]" * 600)
    assert probe._openapi_json_ops(deep) == []

    t = probe.Target("http://127.0.0.1:9", own=False, rate=100.0, max_requests=2)
    with pytest.raises(ExploitError, match="--login-json"):
        probe.login(t, "/login", deep)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text(deep, encoding="utf-8")
    err = mcp_server._syntax_error(bad_json)
    assert "deeply" in err.lower()

    with pytest.raises(ExploitError, match="cannot read the users file"):
        verify.load_users(str(bad_json))


def test_runtime_record_handles_oversized_log_atomically(tmp_path):
    log_path = tmp_path / "obs.jsonl"
    log_path.write_bytes(b"{}\n" * 100)
    obs = runtime.FastAPIMiddleware.__new__(runtime.FastAPIMiddleware)
    obs.log_path = log_path
    obs.max_entries = 5
    obs.errors = 0
    obs.slow_ms = 500.0
    import threading
    obs._lock = threading.Lock()
    obs._record({"method": "GET", "route": "/ok", "status": 200, "duration_ms": 1.0, "has_auth": False, "anomalies": []})
    assert obs.errors == 0
    assert log_path.is_file()
