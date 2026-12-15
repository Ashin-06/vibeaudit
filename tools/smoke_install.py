"""Clean-install smoke test: install what we ship into an empty environment and use it the way a new user would.

    python -m build
    python tools/smoke_install.py dist/*.whl dist/*.tar.gz        # each in its own new virtual environment
    python tools/smoke_install.py dist/*.whl --npm                # also the npm wrapper, running that wheel
    python tools/smoke_install.py --docker vibeaudit:ci           # a local container image

Every target runs the same checks in a folder outside this repository: --version, doctor, rules, a scan of a sample with
findings and one without, every report format (opened and parsed), init, and the documented exit codes. Nothing is
published, and the scans run with --offline. Standard library only, so it needs no development install.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
# tests/test_smoke_install.py checks this list against the renderers the CLI offers
FORMATS = ("json", "sarif", "md", "html", "txt", "docx", "pdf", "prompt", "badge", "junit", "codeclimate", "aibom",
           "compliance:owasp")
VULNERABLE = '''from flask import Flask, request
import os

app = Flask(__name__)


@app.post("/run")
def run():
    os.system(request.args["cmd"])
    return "ok"
'''
CLEAN = '''def add(a, b):
    return a + b
'''


def version() -> str:
    found = re.search(r'__version__ = "([^"]+)"', (ROOT / "src/vibeaudit/__init__.py").read_text(encoding="utf-8"))
    assert found
    return found.group(1)


def parse_report(fmt: str, path: Path) -> None:
    """Fail unless the report is a well-formed file of its format that mentions the finding."""
    data = path.read_bytes()
    assert data, f"{fmt}: empty report"
    if fmt == "json":
        doc = json.loads(data)
        assert [f["rule_id"] for f in doc["findings"]].count("BE002") == 1 and doc["version"] == version(), doc["summary"]
    elif fmt == "sarif":
        run = json.loads(data)["runs"][0]
        assert "BE002" in {r["ruleId"] for r in run["results"]}
    elif fmt == "codeclimate":
        assert json.loads(data)[0]["check_name"]
    elif fmt == "aibom":
        assert json.loads(data)["bomFormat"] == "CycloneDX"
    elif fmt in ("junit", "badge"):
        ET.fromstring(data)  # noqa: S314 - written by the vibeaudit under test
    elif fmt == "docx":
        with zipfile.ZipFile(path) as z:
            assert "word/document.xml" in z.namelist()
    elif fmt == "pdf":
        assert data.startswith(b"%PDF-")
    elif fmt == "html" or fmt.startswith("compliance:"):
        assert b"</html>" in data
    else:  # md, txt, prompt
        assert b"BE002" in data, fmt


def check(name: str, cmd: List[str], work: Path, env: Optional[Dict[str, str]] = None) -> None:
    """Run every check with `cmd` as the vibeaudit command; `work` is its current folder."""
    vuln, clean, empty = work / "my app", work / "clean", work / "empty"  # a space in the path is common on desktops
    for folder in (vuln, clean, empty):
        folder.mkdir(parents=True)
    (vuln / "app.py").write_text(VULNERABLE, encoding="utf-8")
    (clean / "calc.py").write_text(CLEAN, encoding="utf-8")
    reports = work / "reports"
    reports.mkdir()
    if os.name == "posix":  # the container runs as its own user
        for folder in (work, vuln, clean, empty, reports):
            folder.chmod(0o777)
    env = {k: v for k, v in (env or os.environ).items() if k not in ("PYTHONPATH", "PYTHONHOME")}

    def run(code: int, *args: str, says: str = "") -> str:
        p = subprocess.run([*cmd, *args], cwd=work, env=env, capture_output=True, text=True, encoding="utf-8",  # noqa: S603
                           errors="replace", stdin=subprocess.DEVNULL, timeout=600)
        shown = f"$ vibeaudit {' '.join(args)}\n{p.stdout}\n{p.stderr}"
        assert p.returncode == code, f"{name}: exit code {p.returncode}, expected {code}\n{shown}"
        assert says in p.stdout + p.stderr, f"{name}: {says!r} not in the output\n{shown}"
        assert "Traceback" not in p.stderr, f"{name}: a traceback\n{shown}"
        return p.stdout

    scan = ("--offline", "--external", "none", "--no-color")
    run(0, "--version", says=version())
    run(0, "doctor", says="status: ok")
    assert json.loads(run(0, "doctor", "--format", "json"))["version"] == version()
    assert len(json.loads(run(0, "rules", "--format", "json"))) > 200
    run(0, "explain", "BE002", says="Command injection")
    first = run(1, "scan", "my app", *scan, says="exit code 1: findings at or above high")
    for part in ("What matters most", "BE002 app.py:9", "Not covered", "Next ("):
        assert part in first, f"{name}: the first scan does not show {part!r}\n{first}"
    # the command a first scan suggests must work as printed
    suggested = re.search(r'^  (?:npx @ashin06/)?vibeaudit explain (\S+) --path "(.+)"$', first, re.M)
    assert suggested, first
    run(0, "explain", suggested.group(1), "--path", suggested.group(2), says="os.system")
    run(0, "scan", "my app", *scan, "--fail-on", "none")
    run(0, "scan", "clean", *scan, says="Grade: A")
    run(1, "scan", "empty", *scan, says="0 files were scanned")
    run(0, "scan", "empty", *scan, "--allow-empty")
    run(2, "scan", "missing", says="path not found")
    run(2, "scan", "clean", "--no-such-flag", says="vibeaudit scan --help")
    out = {fmt: "reports/" + fmt.replace(":", "-") for fmt in FORMATS}
    wanted = [a for fmt, path in out.items() for a in ("--report", f"{fmt}:{path}")]
    run(1, "scan", "my app", *scan, *wanted)
    for fmt, path in out.items():
        parse_report(fmt, work / path)
    json.loads(run(1, "scan", "my app", *scan, "--report", "json:-"))  # only JSON on stdout
    run(0, "init", "clean", says="created .vibeaudit.toml")
    print(f"ok: {name}", flush=True)


def install(artifact: Path, tmp: Path) -> List[str]:
    """A new virtual environment holding only `artifact`; returns the command of its vibeaudit."""
    venv = tmp / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)  # noqa: S603
    bin_dir = venv / ("Scripts" if os.name == "nt" else "bin")
    subprocess.run([str(bin_dir / "python"), "-m", "pip", "install", "--quiet", "--disable-pip-version-check",  # noqa: S603
                    str(artifact.resolve())], check=True, cwd=tmp)
    return [str(bin_dir / "vibeaudit")]


def npm_wrapper(wheel: Path, tmp: Path) -> None:
    """Pack and install the npm package, then run it through its own virtual environment and, when it is on the
    PATH, through uvx or pipx. The wheel stands in for PyPI, so an unreleased version can be tested."""
    npm, node = shutil.which("npm"), shutil.which("node")
    assert npm and node, "--npm needs Node.js"
    packed = json.loads(subprocess.run([npm, "pack", "--json", "--pack-destination", str(tmp)], cwd=ROOT / "npm",  # noqa: S603
                                       check=True, capture_output=True, text=True).stdout)[0]["filename"]
    tarball = tmp / packed.replace("@", "").replace("/", "-")
    subprocess.run([npm, "install", "--silent", "--no-audit", "--no-fund", "--prefix", str(tmp), str(tarball)],  # noqa: S603
                   check=True)
    cmd = [node, str(tmp / "node_modules/@ashin06/vibeaudit/bin/vibeaudit.js")]
    links = wheel.resolve().parent
    env = {**os.environ, "PIP_NO_INDEX": "1", "PIP_FIND_LINKS": str(links), "UV_NO_INDEX": "1", "UV_FIND_LINKS": str(links),
           "UV_CACHE_DIR": str(tmp / "uv"), "PIPX_HOME": str(tmp / "pipx"), "XDG_CACHE_HOME": str(tmp / "cache")}
    # only Python and Node.js: the wrapper has to create its own virtual environment
    bare = [str(Path(sys.executable).parent), str(Path(node).parent), *(os.environ["PATH"].split(os.pathsep)
            if os.name != "nt" else [os.path.join(os.environ["SYSTEMROOT"], "System32")])]
    bare = [d for d in bare if not any(shutil.which(t, path=d) for t in ("uvx", "pipx"))]
    if shutil.which("node", path=os.pathsep.join(bare)) and any(
            shutil.which(p, path=os.pathsep.join(bare)) for p in ("python3", "python")):
        check("npm wrapper (own virtual environment)", cmd, tmp / "bare", {**env, "PATH": os.pathsep.join(bare)})
    else:
        print("skipped: npm wrapper (own virtual environment): uvx or pipx shares a folder with Python or Node.js here")
    runner = next((t for t in ("uvx", "pipx") if shutil.which(t)), None)
    if runner == "pipx":  # a new PIPX_HOME first fetches pipx's own pip, which is not in the folder with our wheel
        subprocess.run(["pipx", "upgrade-shared"], check=True,  # noqa: S603, S607
                       env={k: v for k, v in env.items() if k not in ("PIP_NO_INDEX", "PIP_FIND_LINKS")})
    if runner:
        check(f"npm wrapper ({runner})", cmd, tmp / "runner", env)


def main() -> int:
    ap = argparse.ArgumentParser(description="Install the built packages into empty environments and use them.")
    ap.add_argument("artifacts", nargs="*", type=Path, help="wheel and sdist files from `python -m build`")
    ap.add_argument("--npm", action="store_true", help="also test the npm wrapper with the given wheel")
    ap.add_argument("--docker", metavar="IMAGE", help="test a local container image")
    a = ap.parse_args()
    wheel = next((p for p in a.artifacts if p.suffix == ".whl"), None)
    if a.npm and not wheel:
        ap.error("--npm needs a wheel")
    if not a.artifacts and not a.docker:
        ap.error("give the built wheel and sdist, or --docker IMAGE")
    for artifact in a.artifacts:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            check(artifact.name, install(artifact, Path(tmp)), Path(tmp) / "work")
    if a.npm and wheel:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            npm_wrapper(wheel, Path(tmp))
    if a.docker:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            work = Path(tmp).resolve() / "work"
            check(f"docker image {a.docker}", ["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL", "-v",
                                               f"{work}:/workspace", a.docker], work)
    return 0


if __name__ == "__main__":
    sys.exit(main())
