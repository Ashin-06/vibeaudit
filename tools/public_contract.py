"""The public interface a release promises to keep (docs/COMPATIBILITY.md): commands and flags, rule ids, report formats,
configuration keys and JSON report fields.

    python tools/public_contract.py          # list what the current code no longer offers; exit 1 if anything is gone
    python tools/public_contract.py --write  # add what is new to tests/public_contract.json (part of every release)

--write only ever adds. Removing something from the contract is a hand edit of the JSON file, so it shows up in review,
and it needs the deprecation steps of docs/COMPATIBILITY.md first. tests/test_public_contract.py runs the comparison.
"""
import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Set

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vibeaudit import __version__, config  # noqa: E402
from vibeaudit.cli import build_parser  # noqa: E402
from vibeaudit.report import RENDERERS, render_json  # noqa: E402
from vibeaudit.rules import RULES  # noqa: E402
from vibeaudit.scanner import Options, scan  # noqa: E402

CONTRACT = ROOT / "tests" / "public_contract.json"
SAMPLE = {
    "app.py": "from flask import Flask, request\nimport os, requests\napp = Flask(__name__)\n\n@app.post('/run')\ndef run():\n"
              "    os.system(request.args['c'])\n    return requests.get(request.args['u']).text\n",
    "requirements.txt": "flask==3.0.3\nrequests==2.32.0\n",
}


def _flags(parser: argparse.ArgumentParser, name: str) -> Dict[str, List[str]]:
    out = {name: sorted({o for a in parser._actions for o in a.option_strings})}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for sub, p in action.choices.items():
                out.update(_flags(p, f"{name} {sub}"))
    return out


def _json_fields() -> List[str]:
    """Dotted names of the fields of a real JSON report, and of every field its schema describes."""
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in SAMPLE.items():
            (Path(tmp) / name).write_text(text, encoding="utf-8")
        report = json.loads(render_json(scan(tmp, Options(offline=True, external="none", cache=False, feedback=False))))
    fields: Set[str] = {*report, *(f"summary.{k}" for k in report["summary"]), *(f"meta.{k}" for k in report["meta"])}
    for part in ("findings", "routes"):
        fields.update(f"{part}[].{k}" for row in report[part] for k in row)

    def described(node: dict, prefix: str) -> None:
        for key, sub in (node.get("properties") or {}).items():
            fields.add(prefix + key)
            described(sub, f"{prefix}{key}.")
            described(sub.get("items") or {}, f"{prefix}{key}[].")

    # timings and reasons inside meta.scan_cache are diagnostics, not a promise
    described(json.loads((ROOT / "src/vibeaudit/data/report.schema.json").read_text(encoding="utf-8")), "")
    return sorted(f for f in fields if not f.startswith("meta.scan_cache."))


def current() -> Dict[str, object]:
    return {"version": __version__, "flags": _flags(build_parser(), "vibeaudit"), "rules": sorted(RULES),
            "report_formats": sorted(RENDERERS), "config_keys": sorted(config.KEYS), "json_fields": _json_fields()}


def removed(contract: dict, now: dict) -> List[str]:
    """What the contract promises and the code no longer has."""
    gone = [f"command `{cmd}`" for cmd in contract["flags"] if cmd not in now["flags"]]
    gone += [f"flag `{cmd} {flag}`" for cmd, flags in contract["flags"].items() for flag in flags
             if cmd in now["flags"] and flag not in now["flags"][cmd]]
    for part in ("rules", "report_formats", "config_keys", "json_fields"):
        gone += [f"{part}: {x}" for x in contract[part] if x not in now[part]]
    return gone


def merge(contract: dict, now: dict) -> dict:
    out = {"version": now["version"], "flags": {}}
    for cmd in sorted({*contract.get("flags", {}), *now["flags"]}):
        out["flags"][cmd] = sorted({*contract.get("flags", {}).get(cmd, []), *now["flags"].get(cmd, [])})
    for part in ("rules", "report_formats", "config_keys", "json_fields"):
        out[part] = sorted({*contract.get(part, []), *now[part]})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Check or extend the recorded public interface.")
    ap.add_argument("--write", action="store_true", help="add new commands, flags, rules and fields to the record")
    a = ap.parse_args()
    now = current()
    contract = json.loads(CONTRACT.read_text(encoding="utf-8")) if CONTRACT.exists() else {}
    if a.write:
        CONTRACT.write_bytes((json.dumps(merge(contract, now), indent=1) + "\n").encode())
        contract = merge(contract, now)
    gone = removed(contract, now)
    print("\n".join(gone) or f"ok: everything promised up to {contract['version']} is still there")
    return 1 if gone else 0


if __name__ == "__main__":
    sys.exit(main())
