"""PR security impact: what a change did to the application's security boundaries.

`vibeaudit impact --base origin/main` scans the base revision (from `git archive`, so the work tree is never
touched) and the current tree, then reports:

- controls weakened: auth, authorization, owner or tenant filters, rate limits, approval and signature checks
  that were in a function at the base revision and are gone from it now, with the function and the prior line;
- routes that were authenticated at the base and are not now, and new unauthenticated routes;
- new external capabilities in changed functions (network calls, shell, file writes, dynamic code);
- new agent or MCP tools, and new dangerous actions on existing tools;
- dependency changes;
- new and resolved findings.

It is a preview feature: the control and capability matching is lexical, so a control moved into a helper with an
unfamiliar name reads as removed. A token that only moved between changed files is not reported.
"""
from __future__ import annotations

import ast
import io
import json
import re
import subprocess
import tarfile
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, Tuple

from . import heuristics as H
from .agentmap import _close
from .gitdiff import DiffError, _git
from .store import read_confined_bytes, run_git

CONTROLS: Dict[str, "re.Pattern[str]"] = {
    "authentication": H.AUTH_EVIDENCE,
    "authorization": H.ADMIN_ROLE_EVIDENCE,
    "owner or tenant filter": H.OWNERSHIP_EVIDENCE,
    "rate limit": H.RATE_LIMIT_EVIDENCE,
    "signature check": H.WEBHOOK_VERIFY,
    "approval check": re.compile(
        r"(?i)\b(?:requires?_?approval|needs?_?approval|human_?in_?the_?loop|interrupt_?before|interrupt\s*\("
        r"|approv(?:e|al|ed)\w*|confirm(?:ation|ed)?\w*\s*\(|ask_?user\w*\s*\()"),
    "CSRF check": re.compile(r"(?i)\bcsrf\w*|\bxsrf\w*|csurf"),
}
CAPABILITIES: Dict[str, "re.Pattern[str]"] = {
    "network call": re.compile(r"\b(?:requests|httpx|aiohttp|urllib\.request|axios|got|ky)\s*\.\s*\w+\s*\(|\bfetch\s*\(|"
                               r"\burlopen\s*\(|\bnew\s+WebSocket\s*\("),
    "shell command": re.compile(r"\bsubprocess\s*\.\s*\w+\s*\(|\bos\s*\.\s*(?:system|popen)\s*\(|\bchild_process\b|"
                                r"\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\("),
    "file write": re.compile(r"""\bopen\s*\([^)]*['"][wax]b?\+?['"]|\.write_(?:text|bytes)\s*\(|\bwriteFile(?:Sync)?\s*\(|"""
                             r"\bshutil\s*\.\s*(?:rmtree|move|copy\w*)\s*\(|\bos\s*\.\s*(?:remove|unlink)\s*\(|\bunlink(?:Sync)?\s*\("),
    "dynamic code": re.compile(r"\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\("),
    "email or message send": re.compile(r"(?i)\b(?:send_?mail|sendEmail|send_message|smtplib|nodemailer|twilio)\b"),
}
PY_EXT = (".py",)
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
JS_HEAD = re.compile(
    r"(?m)^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([\w$]+)\s*(?:<[^>{}\n]{0,100}>)?\s*\("
    r"|^[ \t]*(?:export\s+)?(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]{0,120})?=\s*(?:async\s*)?(?:function\b|\([^()]{0,300}\)\s*(?::[^=\n]{0,120})?=>|[\w$]+\s*=>)"
    r"|^[ \t]*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*([\w$]+)\s*\([^()\n]{0,300}\)\s*(?::[^{\n]{0,120})?\{"
    r"""|\b(?:app|router|server|api|fastify|r)\s*\.\s*(get|post|put|patch|delete|all|route)\s*\(\s*['"`]([^'"`\n]{1,200})""")
JS_NOT_NAMES = {"if", "for", "while", "switch", "catch", "return", "function", "else", "with"}


@dataclass
class Change:
    kind: str  # "removed" (a control) or "added" (a capability)
    category: str
    file: str
    function: str
    line: int  # in the revision where the token is (base for removed, head for added)
    token: str
    code: str  # the whole line, stripped

    def text(self) -> str:
        if self.kind == "removed":
            return (f"`{self.function}` in {self.file} no longer has its {self.category} "
                    f"(base line {self.line}: `{self.code}`)")
        return f"`{self.function}` in {self.file} gains a {self.category}: `{self.code}` (line {self.line})"


def _py_scopes(text: str) -> Iterator[Tuple[str, int, int]]:
    """(qualified function name, first line, last line), decorators included; outermost first."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return

    def walk(node: ast.AST, prefix: str) -> Iterator[Tuple[str, int, int]]:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = prefix + child.name
                if not isinstance(child, ast.ClassDef):
                    first = min([child.lineno] + [d.lineno for d in child.decorator_list])
                    yield name, first, child.end_lineno or child.lineno
                yield from walk(child, name + ".")
    yield from walk(tree, "")


def _js_scopes(text: str) -> Iterator[Tuple[str, int, int]]:
    for m in JS_HEAD.finditer(text):
        name = m.group(1) or m.group(2) or m.group(3)
        if m.group(4):
            name = f"{m.group(4).upper()} {m.group(5)}"
            opener = text.find("(", m.start(4))
        else:
            if name in JS_NOT_NAMES:
                continue
            opener = text.find("{", m.end() - 1 if text[m.end() - 1] == "{" else m.end())
        end = _close(text, opener) if opener >= 0 else -1
        if end < 0:
            continue
        yield name, text.count("\n", 0, m.start()) + 1, text.count("\n", 0, end) + 1


def scopes(path: str, text: str) -> Dict[int, str]:
    """Line number -> innermost function owning it; lines outside every function belong to `<module>`."""
    found = list(_py_scopes(text)) if path.endswith(PY_EXT) else list(_js_scopes(text)) if path.endswith(JS_EXT) else []
    owner: Dict[int, str] = {}
    for name, first, last in sorted(found, key=lambda s: s[2] - s[1], reverse=True):  # widest first, inner overwrite
        for n in range(first, last + 1):
            owner[n] = name
    return owner


def _strip_comment(line: str, path: str) -> str:
    cut = re.search(r"\s#" if path.endswith(PY_EXT) else r"(?:^|\s)//", line)
    return line[:cut.start()] if cut else line


def tokens(path: str, text: str, patterns: Dict[str, "re.Pattern[str]"]) -> List[Tuple[str, str, str, int, str]]:
    """(category, function, normalized token, line, line text) for every match of `patterns`."""
    owner = scopes(path, text)
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        code = _strip_comment(line, path)
        if path.endswith(PY_EXT) and code.lstrip().startswith(("import ", "from ")):
            continue
        for cat, rx in patterns.items():
            for m in rx.finditer(code):
                out.append((cat, owner.get(i, "<module>"), re.sub(r"\s+", "", m.group(0)).lower(), i, line.strip()))
    return out


def diff_tokens(files: Dict[str, Tuple[Optional[str], Optional[str]]], patterns: Dict[str, "re.Pattern[str]"],
                kind: str) -> List[Change]:
    """Tokens lost (kind="removed") or gained (kind="added") per function between base and head texts.

    A token whose count did not change across all the changed files only moved, and is not reported."""
    side = 0 if kind == "removed" else 1
    per: Dict[str, Tuple[list, list]] = {}
    total: List[Counter] = [Counter(), Counter()]
    for rel, texts in files.items():
        both = tuple(tokens(rel, t, patterns) if t is not None else [] for t in texts)
        per[rel] = (both[0], both[1])
        for s in (0, 1):
            total[s].update((c, t) for c, _, t, _, _ in both[s])
    budget = total[side] - total[1 - side]
    out: List[Change] = []
    for rel in sorted(per):
        mine, other = per[rel][side], per[rel][1 - side]
        left = Counter((c, fn, t) for c, fn, t, _, _ in mine) - Counter((c, fn, t) for c, fn, t, _, _ in other)
        seen: Set[Tuple[str, str]] = set()
        for c, fn, t, line, code in mine:
            if left[(c, fn, t)] <= 0 or budget[(c, t)] <= 0 or (fn, c) in seen:
                continue
            left[(c, fn, t)] -= 1
            budget[(c, t)] -= 1
            seen.add((fn, c))  # one line per function and category is enough to act on
            out.append(Change(kind, c, rel, fn, line, t, code[:160]))
    return out


# ------------------------------------------------------------------ git plumbing
MAX_ARCHIVE_MEMBERS = 50_000
MAX_ARCHIVE_MEMBER_BYTES = 50 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 512 * 1024 * 1024


def _safe_tar_members(tar: tarfile.TarFile) -> List[tarfile.TarInfo]:
    """Filter tar entries to safe relative regular files/dirs and enforce archive size caps."""
    members: List[tarfile.TarInfo] = []
    total_bytes = 0
    for m in tar.getmembers():
        if not (m.isfile() or m.isdir()):
            continue
        if not m.name or "\x00" in m.name or m.name.startswith(("/", "\\", "..")) or ":" in m.name:
            continue
        parts = Path(m.name).parts
        if Path(m.name).is_absolute() or ".." in parts:
            continue
        members.append(m)
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise DiffError("git archive exceeds maximum file count")
        if m.isfile():
            if m.size < 0 or m.size > MAX_ARCHIVE_MEMBER_BYTES:
                raise DiffError("git archive contains an oversized file")
            total_bytes += m.size
            if total_bytes > MAX_ARCHIVE_TOTAL_BYTES:
                raise DiffError("git archive exceeds maximum uncompressed size")
    return members


def extract(root: Path, rev: str, dest: Path) -> None:
    if not rev or rev.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in rev):
        raise DiffError(f"not a git revision: {rev!r}")
    try:
        data = run_git(["archive", "--format=tar", rev], repo=root, timeout=300)
    except (OSError, subprocess.SubprocessError) as e:
        raise DiffError(f"git is not available: {e}") from None
    if data.returncode != 0:
        raise DiffError(data.stderr.decode("utf-8", "replace").strip() or "git archive failed")
    with tarfile.open(fileobj=io.BytesIO(data.stdout)) as tar:
        members = _safe_tar_members(tar)
        tar.extractall(dest, members=members, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))  # type: ignore[arg-type]  # noqa: S202 - members filtered and size-bounded above


def changed_files(root: Path, point: str) -> Dict[str, Tuple[Optional[str], Optional[str]]]:
    """rel path -> (base text, head text); None where the file does not exist on that side."""
    if not point or point.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in point):
        raise DiffError(f"not a git revision: {point!r}")
    out: Dict[str, Tuple[Optional[str], Optional[str]]] = {}
    names = _git(root, "diff", "--relative", "--name-status", "--no-renames", point, "--")
    names += "".join(f"A\t{r}\n" for r in _git(root, "ls-files", "--others", "--exclude-standard").splitlines() if r.strip())
    for row in names.splitlines():
        status, _, rel = row.partition("\t")
        if not rel or not rel.endswith(PY_EXT + JS_EXT + (".go", ".rb", ".php", ".java", ".kt", ".cs", ".rs")):
            continue
        base = None
        if status[:1] != "A":
            try:
                base = _git(root, "show", f"{point}:./{rel}")
            except DiffError:
                base = None
        head: Optional[str] = None
        if status[:1] != "D":
            try:
                head = read_confined_bytes(root, Path(rel), 5 * 1024 * 1024).decode("utf-8", errors="replace")
            except (OSError, PermissionError, ValueError):
                head = None
        out[rel] = (base, head)
    return out


# ------------------------------------------------------------------ report
def _scan(path: Path):
    from .config import project_options
    from .files import Project
    from .scanner import scan
    opts = project_options(str(path), offline=True, external="none")
    project = Project(path, opts.excludes, opts.max_file_bytes)
    return scan(str(path), opts, project=project), project


def _tools(project) -> Dict[str, dict]:
    from .agentmap import inventory
    try:
        return {f"{t['module']}:{t['name']}": t for t in inventory(project)["tools"]}  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - the tool map is extra context; never fail the report over it
        return {}


def _deps(project) -> Dict[Tuple[str, str], Optional[str]]:
    from .deps import collect
    return {(d.ecosystem, d.name.lower()): d.version for d in collect(project)}


def _paths(res) -> List[dict]:
    """Ranked attack paths from the scan's attack graph (see attackgraph.py)."""
    return list((res.meta.get("attack_graph") or {}).get("paths") or [])


def build(root: str, base: str) -> dict:
    head = Path(root).resolve()
    if _git(head, "rev-parse", "--is-inside-work-tree").strip() != "true":
        raise DiffError("not a git repository")
    try:
        point = _git(head, "merge-base", base, "HEAD").strip()
    except DiffError:
        point = base
    prefix = _git(head, "rev-parse", "--show-prefix").strip()
    with tempfile.TemporaryDirectory(prefix="vibeaudit-base-") as tmp:
        extract(head, f"{point}:{prefix}" if prefix else point, Path(tmp))
        base_res, base_proj = _scan(Path(tmp))
        base_tools, base_deps = _tools(base_proj), _deps(base_proj)
    head_res, head_proj = _scan(head)
    head_tools, head_deps = _tools(head_proj), _deps(head_proj)
    files = changed_files(head, point)

    old_fp = {f.fingerprint for f in base_res.findings}
    new_fp = {f.fingerprint for f in head_res.findings}
    brief = lambda f: {"rule_id": f.rule_id, "severity": f.severity, "file": f.file, "line": f.line,  # noqa: E731
                       "title": f.title, "message": f.message, "preview": f.preview}

    def route_key(r: dict) -> Tuple[str, str]:
        return ("/".join(sorted(r["methods"])), r["path"])
    base_routes = {route_key(d): d for d in (r.to_dict() for r in base_res.routes)}
    weakened_routes, new_open_routes = [], []
    for r in (x.to_dict() for x in head_res.routes):
        before = base_routes.get(route_key(r))
        row = {"methods": sorted(r["methods"]), "path": r["path"], "file": r["file"], "line": r["line"]}
        if before is not None and before["authenticated"] and not r["authenticated"]:
            weakened_routes.append({**row, "was": before["auth_evidence"] or "authenticated"})
        elif before is None and not r["authenticated"] and (r["writes_data"] or r["calls_llm"]):
            new_open_routes.append(row)

    new_tools, new_actions = [], []
    for key, t in sorted(head_tools.items()):
        row = {"name": t["name"], "file": t["file"], "line": t["line"], "actions": t["actions"], "guards": t["guards"]}
        if key not in base_tools:
            new_tools.append(row)
        else:
            gained = {k: v for k, v in t["actions"].items() if k not in base_tools[key]["actions"]}
            if gained:
                new_actions.append({**row, "actions": gained})

    deps = {"added": [], "removed": [], "changed": []}  # type: Dict[str, List[dict]]
    for dk in sorted(set(base_deps) | set(head_deps)):
        eco, name = dk
        if dk not in base_deps:
            deps["added"].append({"ecosystem": eco, "name": name, "version": head_deps[dk]})
        elif dk not in head_deps:
            deps["removed"].append({"ecosystem": eco, "name": name, "version": base_deps[dk]})
        elif base_deps[dk] != head_deps[dk]:
            deps["changed"].append({"ecosystem": eco, "name": name, "from": base_deps[dk], "to": head_deps[dk]})

    return {
        "base": base, "merge_base": point, "files_changed": sorted(files),
        "controls_weakened": [asdict(c) for c in diff_tokens(files, CONTROLS, "removed")],
        "routes_weakened": weakened_routes,
        "new_unauthenticated_routes": new_open_routes,
        "new_capabilities": [asdict(c) for c in diff_tokens(files, CAPABILITIES, "added")],
        "new_agent_tools": new_tools,
        "new_tool_actions": new_actions,
        "dependencies": deps,
        "new_findings": [brief(f) for f in head_res.findings if f.fingerprint not in old_fp],
        "resolved_findings": [brief(f) for f in base_res.findings if f.fingerprint not in new_fp],
        "new_attack_paths": [{"title": p["title"], "severity": p["severity"], "score": p["score"],
                              "steps": [f"{st['file']}:{st['line']}" for st in p["steps"] if st.get("line")]}
                             for p in _paths(head_res) if p["title"] not in {q["title"] for q in _paths(base_res)}],
        "score": {"base": base_res.score, "head": head_res.score},
    }


def weakened(report: dict) -> int:
    return len(report["controls_weakened"]) + len(report["routes_weakened"])


def _md_safe(s: object) -> str:
    """Neutralise mentions, HTML comments, line breaks, and inline code delimiters in repository text."""
    return str(s).replace("\r", " ").replace("\n", " ").replace("<!--", "&lt;!--").replace("@", "@<!-- -->").replace("`", "'")


def _format_dep_row(x: dict, kind: str) -> str:
    if kind == "added":
        ver = f" {_md_safe(x['version'])}" if x["version"] else ""
        return f"added {_md_safe(x['ecosystem'])} `{_md_safe(x['name'])}`{ver}"
    if kind == "removed":
        return f"removed {_md_safe(x['ecosystem'])} `{_md_safe(x['name'])}`"
    return f"{_md_safe(x['ecosystem'])} `{_md_safe(x['name'])}` {_md_safe(x['from'] or '?')} -> {_md_safe(x['to'] or '?')}"


def _format_tool_row(t: dict, is_new: bool) -> str:
    acts = ", ".join(f"{_md_safe(k)} via `{_md_safe(v)}`" for k, v in t["actions"].items())
    if is_new:
        guards = f"; guards: {', '.join(_md_safe(g) for g in t['guards'])}" if t["guards"] else ""
        return f"`{_md_safe(t['name'])}` ({_md_safe(t['file'])}:{t['line']}): {acts or 'no dangerous action'}{guards}"
    return f"`{_md_safe(t['name'])}` ({_md_safe(t['file'])}:{t['line']}) can now {acts}"


def _format_change_row(c: dict) -> str:
    ch = Change(**c)
    fn, file_s, cat, code = _md_safe(ch.function), _md_safe(ch.file), _md_safe(ch.category), _md_safe(ch.code)
    if ch.kind == "removed":
        return f"`{fn}` in {file_s} no longer has its {cat} (base line {ch.line}: `{code}`)"
    return f"`{fn}` in {file_s} gains a {cat}: `{code}` (line {ch.line})"


def to_markdown(r: dict) -> str:
    out = [f"## Security impact vs `{_md_safe(r['base'])}`", ""]
    s = r["score"]
    out.append(f"Score {s['base']} -> {s['head']}. {len(r['new_findings'])} new and {len(r['resolved_findings'])} "
               f"resolved findings; {weakened(r)} security controls weakened; {len(r['new_agent_tools'])} new agent "
               f"or MCP tools; {sum(len(v) for v in r['dependencies'].values())} dependency changes.")

    def section(title: str, rows: List[str]) -> None:
        if rows:
            out.extend(["", f"### {title}", ""] + [f"- {x}" for x in rows])
    section("Security controls weakened",
            [_format_change_row(c) for c in r["controls_weakened"]]
            + [f"`{'/'.join(_md_safe(m) for m in x['methods'])} {_md_safe(x['path'])}` ({_md_safe(x['file'])}:{x['line']}) "
               f"was authenticated ({_md_safe(x['was'])}) and is not now" for x in r["routes_weakened"]])
    section("New routes without authentication that write data or call a model",
            [f"`{'/'.join(_md_safe(m) for m in x['methods'])} {_md_safe(x['path'])}` ({_md_safe(x['file'])}:{x['line']})"
             for x in r["new_unauthenticated_routes"]])
    section("New agent or MCP tools",
            [_format_tool_row(t, True) for t in r["new_agent_tools"]]
            + [_format_tool_row(t, False) for t in r["new_tool_actions"]])
    section("New external capabilities", [_format_change_row(c) for c in r["new_capabilities"]])
    d = r["dependencies"]
    section("Dependency changes",
            [_format_dep_row(x, k) for k in ("added", "removed", "changed") for x in d[k]])
    section("New attack paths (candidates unless verified)", [f"**{_md_safe(p['severity'])}** {_md_safe(p['title'])} ({', '.join(_md_safe(st) for st in p['steps'][:4])})"
                                  for p in r["new_attack_paths"]])
    section("New findings", [f"**{_md_safe(f['severity'])}** {_md_safe(f['rule_id'])} {_md_safe(f['title'])} - {_md_safe(f['file'])}:{f['line']}"
                             + (" (preview)" if f["preview"] else "") for f in r["new_findings"]])
    section("Resolved findings", [f"{_md_safe(f['rule_id'])} {_md_safe(f['title'])} - {_md_safe(f['file'])}:{f['line']}" for f in r["resolved_findings"]])
    out += ["", "<sub>vibeaudit impact (preview): control matching is lexical; check each item in the diff.</sub>", ""]
    return "\n".join(out)


def to_json(r: dict) -> str:
    return json.dumps(r, indent=2)
