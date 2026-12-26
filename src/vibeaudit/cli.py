"""Command line interface."""
from __future__ import annotations

import argparse
import json
import math
import os
import shlex
import sys
import urllib.parse
from typing import Any, List, Optional, Tuple

from pathlib import Path

from . import __version__, compliance
from .config import ConfigError
from .config import load as load_config
from .model import SEVERITIES, at_least
from .report import EXTENSIONS, RENDERERS, Result, printable, render_text, write_report
from .rules import CATEGORIES, RULES, confidence, known_limitations
from .store import loads_json, read_bounded_bytes, read_confined_bytes, verify_confined_path, write_atomic


def _md_cell(s: object) -> str:
    return printable(str(s)).replace("|", "\\|").replace("`", "'")


def _parse_positive_float(raw: Any, flag: str) -> Optional[float]:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        print(f"vibeaudit: {flag} must be a positive number of seconds", file=sys.stderr)
        return None
    val = float(raw)
    if not math.isfinite(val) or val <= 0:
        print(f"vibeaudit: {flag} must be a positive number of seconds", file=sys.stderr)
        return None
    return val


def _safe_unlink_confined(root: Path, rel: str) -> None:
    try:
        rel_p = Path(rel)
        if rel_p.is_absolute():
            return
        target = verify_confined_path(root, rel_p, must_be_file=True)
        if target.is_symlink():
            return
        target.unlink(missing_ok=True)
    except (PermissionError, ValueError, OSError):
        return


def _write_output(path: str, content: str | bytes) -> None:
    data = content if isinstance(content, bytes) else content.replace("\r\n", "\n").encode("utf-8")
    if not write_atomic(Path(path), data, respect_umask=True):
        raise OSError(f"cannot write {path}")


def _write_regress_file(out_dir: str, name: str, text: str) -> Path:
    from .files import not_relative

    if not_relative(name):
        raise ValueError(f"unsafe regression test path: {name!r}")
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    verify_confined_path(root, Path(name), must_be_file=False)
    dest = root / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not write_atomic(dest, text.encode("utf-8"), respect_umask=True):
        raise OSError(f"cannot write regression test {name!r} inside {out_dir!r}")
    return dest


def _reconfigure_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if reconf is not None:
            try:
                reconf(errors="replace")
            except (AttributeError, ValueError):
                pass  # a replaced or non-text stream cannot be reconfigured; keep its defaults


def build_parser() -> argparse.ArgumentParser:
    from .config import PROFILES

    p = argparse.ArgumentParser(
        prog="vibeaudit",
        description="Security and quality audit for AI-generated (vibe-coded) and LLM-powered apps.")
    p.add_argument("--version", action="version", version=f"vibeaudit {__version__}")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan a project directory")
    s.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    s.add_argument("-r", "--report", action="append", default=[], metavar="FORMAT[:PATH]",
                   help="write a report: json, sarif, md, html, txt, docx (Word), pdf, prompt (a fix brief for AI assistants), badge (SVG), junit (test report XML), codeclimate (GitLab Code Quality), aibom (CycloneDX 1.6 AI-BOM JSON) or compliance:FRAMEWORK (an HTML compliance aid for owasp, owasp-llm, eu-ai-act, soc2, hipaa, gdpr, or indicatively for India dpdp, cert-in, rbi or sebi-cscrf; not a certification or legal advice), optionally with a path ('-' for stdout). Repeatable.")
    s.add_argument("--fail-on", default=None, choices=SEVERITIES[:4] + ["none"],
                   help="exit with code 1 if any finding is at least this severe (default: high)")
    s.add_argument("--min-severity", default=None, choices=SEVERITIES, help="hide findings below this severity (default: low)")
    s.add_argument("--offline", action="store_true", default=None, help="no network: skip registry and vulnerability lookups")
    s.add_argument("--update", dest="update_feed", action="store_true",
                   help="refresh the signed threat feed before scanning (at most once a day; skipped when frozen or "
                        "offline; also on with VIBEAUDIT_AUTO_UPDATE=1)")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths matching GLOB (repeatable)")
    s.add_argument("--disable", action="append", default=[], metavar="RULE_OR_CATEGORY",
                   help="disable a rule id (e.g. QA002) or a category (e.g. quality). Repeatable, comma lists allowed.")
    s.add_argument("--external", default=None,
                   help="third-party scanners to run: auto (those installed), none, or a list like gitleaks,bandit")
    s.add_argument("--baseline", metavar="FILE", help="hide findings already present in this JSON report")
    s.add_argument("--write-baseline", metavar="FILE", help="save all current findings as a baseline and exit 0")
    s.add_argument("--fail-on-regression", type=int, default=None, metavar="N",
                   help="exit with code 1 if the whole project's score is more than N points below the score in the "
                        "--baseline report (computed before --baseline, --diff and --staged hide findings)")
    s.add_argument("--max-file-size", type=int, default=None, help="skip files larger than this many bytes (default: 1000000)")
    s.add_argument("--file-timeout", type=float, default=None,
                   help="seconds each analysis step may spend on one file before it is stopped (default: 30)")
    s.add_argument("--scan-timeout", type=float, default=None, metavar="SECONDS",
                   help="overall wall-clock cap in seconds for analyzer stages (default: unlimited)")
    s.add_argument("--fail-on-partial", action="store_true", default=None,
                   help="exit with code 1 when any file, history commit or analyzer stage was skipped or timed out (partial coverage)")
    s.add_argument("--allow-empty", action="store_true", default=None,
                   help="exit 0 even when 0 files are scanned instead of failing with an empty-scan error")
    s.add_argument("--score-model", default=None, choices=["diminishing-v2", "linear-v1"],
                   help="scoring formula: diminishing-v2 (default, size-normalized) or linear-v1 (legacy 100 - penalty)")
    s.add_argument("--profile", default=None, choices=list(PROFILES),
                   help="preset rule and threshold profile (vibe-web, security, ai-agent, production-quality, strict-ci)")
    s.add_argument("-j", "--jobs", type=int, default=None, metavar="N",
                   help="parallel worker processes for repos of 64 files or more (default: 0 = auto, up to 4; 1 = one process)")
    s.add_argument("--llm", choices=["gemini", "openai", "openrouter", "anthropic"],
                   help="use an LLM to triage findings (needs GEMINI_API_KEY / OPENAI_API_KEY / OPENROUTER_API_KEY / ANTHROPIC_API_KEY)")
    s.add_argument("--llm-model", help="model name for the LLM provider")
    s.add_argument("--llm-review", action="store_true", help="also ask the LLM to review the riskiest files for missed issues")
    s.add_argument("--llm-max-requests", type=int, default=None, help="hard cap on LLM requests per scan (default: 10)")
    s.add_argument("--privacy-report", action="store_true",
                   help="print what redacted files, line ranges and byte counts --llm / --llm-review would transmit, without sending data or needing an API key")
    s.add_argument("--plugin", action="append", default=[], metavar="FILE_OR_MODULE",
                   help="load custom rules from a Python file or module (repeatable; runs that code)")
    s.add_argument("--staged", action="store_true", help="report only findings on lines staged for commit (pre-commit hooks)")
    s.add_argument("--diff", metavar="REV", help="report only findings on lines changed since REV, e.g. origin/main (pull requests)")
    s.add_argument("--config", metavar="FILE", help="read settings from this TOML file instead of .vibeaudit.toml / pyproject.toml")
    s.add_argument("--base", metavar="REV",
                   help="read .vibeaudit.toml from git revision REV (the pull request's base branch) instead of the "
                        "working tree, and report config drift: excludes, disabled rules and other weakening settings "
                        "the working tree adds, and new inline `vibeaudit: ignore` comments on lines changed since REV")
    s.add_argument("--fail-on-config-drift", action="store_true",
                   help="with --base: exit with code 1 when there is any config drift (fail-closed CI)")
    s.add_argument("--no-config", action="store_true",
                   help="ignore configuration and feedback files in the scanned project")
    s.add_argument("--no-feedback", action="store_true",
                   help="ignore .vibeaudit/feedback.json verdicts and rule auto-demotion during this scan")
    s.add_argument("--no-cache", action="store_true", help="do not read or write cached registry, vulnerability and LLM answers")
    s.add_argument("--monorepo", action="store_true", default=None,
                   help="scan every package (a folder with its own package.json, pyproject.toml or requirements file) "
                        "as a project of its own, against its own manifest, with a score per package")
    s.add_argument("--include-preview", action="store_true", default=None,
                   help="count findings of preview rules toward --fail-on and the score (they are always reported)")
    s.add_argument("--no-gate-severe-preview", action="store_true", default=None,
                   help="do not count severe preview rules (injection, eval, deserialization, open redirect, XSS) "
                        "toward --fail-on and the score; by default they count")
    s.add_argument("--history", action="store_true", default=False,
                   help="also scan recent git commit history for high-confidence leaked provider keys and private keys")
    s.add_argument("--verify-secrets", action="store_true", default=False,
                   help="opt in: send each committed GitHub, OpenAI, Stripe, Slack or AWS key to that provider's own API "
                        "(one read-only identity call each, rate-limited) and report active, inactive or unknown with "
                        "rotation steps. Off by default; command line only; skipped with --offline")
    s.add_argument("--risk-signals", action="store_true", default=False,
                   help="opt in: ask npm, PyPI and GitHub about the publisher and build provenance of each direct package and the "
                        "tag behind each pinned action, and report changes as low-severity risk signals (DEP015, DEP016). "
                        "Command line only; skipped with --offline")
    s.add_argument("--history-commits", type=int, default=200, metavar="N",
                   help="maximum commits to inspect when --history is set (default: 200)")
    s.add_argument("--require-ignore-reason", action="store_true", default=None,
                   help="require an explanation (`-- reason`) on inline `vibeaudit: ignore` comments")
    s.add_argument("-q", "--quiet", action="store_true", help="print only the summary")
    s.add_argument("--no-color", action="store_true", help="disable colored output")

    m = sub.add_parser("routes", help="route authorization matrix: every HTTP entry point with its auth guard, rate limit, "
                                      "input validation and owner check, and the anomalies (a guard its siblings have)")
    m.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    m.add_argument("--format", choices=["text", "json", "md", "sarif"], default="text")
    m.add_argument("--fail-on-anomaly", action="store_true", help="exit with code 1 when any route has an anomaly")
    m.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths matching GLOB (repeatable)")

    mp = sub.add_parser("map", help="compact map of a repository for AI assistants and people: entry points, modules, routes with "
                                    "their auth state, callers and callees (preview)",
                        description="Print a short overview of the repository, or answer one question about it, so that only the "
                                    "code that matters has to be read. Links found through definitions, imports and types are "
                                    "resolved; the others are marked as guesses. Offline; comments and string values are left out.")
    mp.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    ask = mp.add_mutually_exclusive_group()
    ask.add_argument("--symbol", metavar="NAME", help="where NAME is defined, what calls it and what it calls; also a route, data "
                                                      "store, service or tool. FILE:NAME or FILE:LINE picks one of several")
    ask.add_argument("--file", metavar="PATH", help="what a file defines, what it uses and what uses it")
    ask.add_argument("--path", nargs=2, metavar=("A", "B"), dest="between", help="how A reaches B")
    mp.add_argument("--budget", type=int, default=2000, metavar="TOKENS",
                    help="longest markdown output, in tokens estimated as characters / 3 (default: 2000)")
    mp.add_argument("--format", choices=["md", "json"], default="md",
                    help="markdown (default), or JSON: the full graph (schema: data/map.schema.json) or the full answer")
    mp.add_argument("-o", "--output", metavar="FILE", help="write the map here instead of stdout")
    mp.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths matching GLOB (repeatable)")

    ag = sub.add_parser("agents", help="list the project's agent tools, what each can do and what it trusts, and the "
                                       "untrusted-content-to-action chains (LLM029, LLM030)")
    ag.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    ag.add_argument("--format", choices=["text", "json", "html"], default="text", help="html needs --security or --simulate")
    ag.add_argument("-o", "--output", default="-", metavar="FILE")
    ag.add_argument("--security", action="store_true",
                    help="one security report: permissions, tool execution, prompt injection, memory and retrieval "
                         "poisoning, cross-agent trust and data exfiltration paths, from a scan and the attack graph")
    ag.add_argument("--simulate", metavar="TOOL", help="list what an agent holding TOOL (a name or id) could read, change or "
                                                       "send, alone and with its other tools; nothing is run")
    ag.add_argument("--tree", action="store_true", help="text view of the agent graph: supervisor -> agents -> tools, "
                    "each agent's credentials and sensitive resources, then the risks")

    w = sub.add_parser("watch", help="re-scan whenever a file changes and print new and fixed findings",
                       description="Scan once, then poll the project and re-scan after every change, reusing what "
                                   "is unchanged. Prints the findings that appeared (+) or went away (-). Offline, "
                                   "no external tools; stop with Ctrl+C.")
    w.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    w.add_argument("--interval", type=float, default=1.0, help="seconds between checks for changes (default: 1)")
    w.add_argument("--min-severity", default=None, choices=SEVERITIES, help="hide findings below this severity")
    w.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths matching GLOB (repeatable)")
    w.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")

    v = sub.add_parser("review", help="pull request review comments (with suggested fixes) for findings on changed lines",
                       description="Scan as `scan --diff BASE` does and turn each finding on a changed line into a "
                                   "review comment, with a GitHub suggestion when a `vibeaudit fix` codemod applies. "
                                   "Prints the review as JSON; --post sends it to the pull request (GitHub Actions, "
                                   "GITHUB_TOKEN with pull-requests: write).")
    v.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    v.add_argument("--diff", required=True, metavar="REV", help="base revision of the pull request, e.g. origin/main")
    v.add_argument("--post", action="store_true", help="post the review to the pull request instead of printing it")
    v.add_argument("--max-comments", type=int, default=30, help="most severe findings to comment on (default: 30)")
    v.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths matching GLOB (repeatable)")
    v.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")
    v.add_argument("--base", metavar="REV",
                   help="read .vibeaudit.toml and .vibeauditignore from git revision REV and call out config drift in the review")
    v.add_argument("--fail-on-config-drift", action="store_true",
                   help="with --base: exit with code 1 when there is any config drift")

    im = sub.add_parser("impact", help="PR security impact: controls weakened, new agent tools and capabilities, "
                                       "dependency changes, new and resolved findings (preview)",
                        description="Scan the base revision (via git archive; the work tree is not touched) and the "
                                    "current tree, and report what the change did to the security boundaries.")
    im.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    im.add_argument("--base", required=True, metavar="REV", help="base revision of the pull request, e.g. origin/main")
    im.add_argument("--format", choices=["md", "json"], default="md", help="markdown for a PR comment (default) or JSON")
    im.add_argument("-o", "--output", metavar="FILE", help="write the report here instead of stdout")
    im.add_argument("--fail-on-weakened", action="store_true",
                    help="exit with code 1 when a security control or a route's authentication was removed")

    x = sub.add_parser("fix", help="show (or --apply) deterministic fixes for findings that have one obvious repair",
                       description="Print a unified diff that fixes every finding a codemod covers: request timeouts "
                                   "(REL001), output token limits (LLM003), guarded JSON parsing of model output (LLM011), "
                                   "pinned JWT algorithms (BE016, AUTH011), Decimal money columns (DATA004), CORS "
                                   "origins with credentials (BE012), TLS verify flags (BE013), debug mode flags (BE011) "
                                   "and Redis key expiries (DATA013). Nothing is written without --apply. With --llm, "
                                   "findings without a codemod get a model-written patch in a .patch file, never applied.")
    x.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    x.add_argument("--apply", action="store_true", help="write the fixes to the files instead of printing the diff")
    x.add_argument("--verify", action="store_true",
                   help="check the written fixes and roll them back on failure; --apply does this by default")
    x.add_argument("--no-verify", action="store_true", help="with --apply, write the fixes without checking them afterwards")
    x.add_argument("--test", metavar="CMD", help="with --apply, also run this test command in the project (for example "
                   "\"pytest -q\"), before and after the fix; a failing run after it rolls the fix back")
    x.add_argument("--approve", action="append", default=[], metavar="RULE",
                   help="with --apply, write this high-impact fix without asking: AUTH011 and BE016 (authentication), BE012 "
                   "(CORS), BE013 (TLS verification), DATA004 (money columns), or all (repeatable, comma lists allowed). "
                   "Without it vibeaudit asks at a terminal and leaves them out elsewhere")
    x.add_argument("--report", metavar="FILE", help="write the result as JSON ('-' for stdout): each fix with its status, "
                   "the findings before and after, the checks and the diffs")
    x.add_argument("--prove", action="store_true",
                   help="write a regression test for each fix (pytest, jest or vitest) and run it on the original and the "
                   "fixed code in a temporary directory: a fix is proved when the test fails before and passes after. "
                   "With --apply, unproved fixes are not written and proved tests are added. Runs a test runner: needs "
                   "--allow-exec or a yes at the prompt")
    x.add_argument("--allow-exec", action="store_true", help="with --prove, run the test runner without asking; "
                   "also allows the project's own tsc in node_modules for the type check after a fix")
    x.add_argument("--rule", action="append", default=[], metavar="RULE",
                   help="fix only these rules (repeatable, comma lists allowed)")
    x.add_argument("--max-tokens", type=int, default=None, metavar="N",
                   help="output token limit inserted by the LLM003 codemod (default: 4096)")
    x.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths matching GLOB (repeatable)")
    x.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")
    x.add_argument("--llm", choices=["gemini", "openai", "openrouter", "anthropic"],
                   help="ask an LLM for patches for findings without a codemod (auth, transactions, ...); needs an API key")
    x.add_argument("--llm-model", help="model name for the LLM provider")
    x.add_argument("--llm-max-requests", type=int, default=10, help="hard cap on LLM requests (default: 10)")
    x.add_argument("--patch", default="vibeaudit-fix.patch", metavar="FILE",
                   help="where --llm writes its patch (default: vibeaudit-fix.patch); it is never applied")
    x.add_argument("-q", "--quiet", action="store_true", help="do not list skipped findings")

    mcp_p = sub.add_parser("mcp", help="run a Model Context Protocol server on stdio for coding agents")
    mcp_p.add_argument("--root", action="append", default=[], metavar="DIR",
                       help="confine filesystem tools to DIR (repeatable; defaults to current working directory)")
    mcp_p.add_argument("--untrusted", action="store_true",
                       help="fail-closed untrusted-project mode: ignore repository config, .vibeauditignore, baselines and feedback unless opted in")
    mcp_p.add_argument("--allow-client-roots", action="store_true",
                       help="allow MCP client-supplied workspace roots outside the server working directory")
    mpin = sub.add_parser("mcp-pin", help="start stdio MCP servers (this runs their code; only tools/list is asked) and pin "
                                          "a SHA-256 of every tool definition in mcp-manifest.lock.json")
    mpin.add_argument("target", nargs="*", help="a server command (quoted, or after --), or with --config the server names "
                                                "to pin (default: every stdio server in the config)")
    mpin.add_argument("--config", metavar="FILE", help="an MCP client config (.mcp.json, claude_desktop_config.json, ...)")
    mpin.add_argument("-o", "--output", default="mcp-manifest.lock.json", metavar="FILE", help="lockfile to write")
    mpin.add_argument("--timeout", type=float, default=15.0, help="seconds to wait for each server (default: 15)")
    mpin.add_argument("--inherit-env", action="store_true",
                      help="pass this shell's whole environment to the servers (default: PATH, HOME, temp and locale only)")
    mpin.add_argument("--env", action="append", default=[], metavar="NAME",
                      help="also pass this environment variable to the servers (repeatable)")
    mpin.add_argument("--container", default="", metavar="CMD",
                      help='run each server through this container command, e.g. "docker run -i --rm --network none node:22"; '
                           "kept in the lockfile so mcp-diff runs servers the same way")
    mpin.add_argument("--check", action="store_true",
                      help="do not write: re-fetch the servers in --output and exit 1 on any drift (same as mcp-diff)")
    mdiff = sub.add_parser("mcp-diff", help="re-fetch pinned MCP servers and report changed, added, removed or newly "
                                            "dangerous tools and tool-name shadowing; exits 1 on any change")
    mdiff.add_argument("lockfile", nargs="?", default="mcp-manifest.lock.json")
    mdiff.add_argument("--format", choices=["text", "json"], default="text")
    mdiff.add_argument("--timeout", type=float, default=15.0, help="seconds to wait for each server (default: 15)")
    for parser in (mpin, mdiff):
        parser.add_argument("--allow-exec", action="store_true",
                            help="start the server commands read from --config or the lockfile without asking (they are "
                                 "printed first); without it vibeaudit asks at a terminal and refuses elsewhere, e.g. in CI")
    mt = sub.add_parser("mcp-test", help="call the tools of your own stdio MCP server in a temporary folder and report "
                                         "what was observed: boundary escapes, leaked secrets, instructions in output")
    mt.add_argument("target", nargs="*", help="the server command (quoted, or after --; {workspace} becomes the temporary "
                                              "folder), or with --config one server name")
    mt.add_argument("--config", metavar="FILE", help="an MCP client config (.mcp.json, claude_desktop_config.json, ...)")
    mt.add_argument("--allow-exec", action="store_true",
                    help="start the server without asking; without it vibeaudit asks at a terminal and refuses elsewhere")
    mt.add_argument("--tool", action="append", default=[], metavar="NAME",
                    help="test this tool (repeatable; default: the tools annotated read-only)")
    mt.add_argument("--allow-writes", action="store_true",
                    help="also test tools that could change something (write, send, run, pay)")
    mt.add_argument("--args", action="append", default=[], metavar="TOOL=JSON",
                    help="arguments of a valid call, where an example made from the schema is not enough (repeatable)")
    mt.add_argument("--expect-host", action="append", default=[], metavar="HOST",
                    help="a host the server is meant to connect to (repeatable)")
    mt.add_argument("--env", action="append", default=[], metavar="NAME",
                    help="pass this environment variable to the server (repeatable); its value is never printed")
    mt.add_argument("--timeout", type=float, default=10.0, help="seconds to wait for each answer (default: 10)")
    mt.add_argument("--format", choices=["text", "json"], default="text")
    mt.add_argument("-o", "--output", default="-", metavar="FILE")
    sub.add_parser("lsp", help="run a Language Server Protocol server on stdio (diagnostics and fix code actions for editors)")

    st = sub.add_parser("studio", help="open a local web UI: routes, data flows and the score of one project",
                        description="Scan the project and serve a web UI on 127.0.0.1 only, with a random token in "
                                    "the link: routes with auth, write and AI badges, data flows from user input and "
                                    "model output to sinks, and the score by domain, category and rule.")
    st.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    st.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: any free port)")
    st.add_argument("--no-browser", action="store_true", help="print the link instead of opening a browser")
    st.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")

    cl = sub.add_parser("claims", help="check the security claims in README, SECURITY.md and docs against code, tests "
                                       "and findings (experimental)",
                        description="Find security claims (single-use, tamper-evident, never leaves the server, "
                                    "encrypted at rest, rate limited, ...) in the README, SECURITY.md and docs, and report "
                                    "each as supported (a test or code pattern backs it), unsupported (nothing backs it) or "
                                    "contradicted (a finding contradicts it; also reported by scan as CLM001).")
    cl.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    cl.add_argument("--format", choices=["text", "json"], default="text")
    cl.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")
    cl.add_argument("--fail-on", choices=["contradicted", "unsupported"],
                    help="exit 1 when a claim is contradicted (or, with unsupported, also when one is unsupported)")

    e = sub.add_parser("explain", help="explain a rule (BE001) with unsafe/safe examples, or a finding's data flow",
                       description="Pass a rule ID (for example `BE001`) to view why it matters, how to fix it and "
                                   "unsafe/safe code examples; or pass FINDING (`FILE:LINE`, `FILE:LINE:RULE` or a "
                                   "fingerprint prefix) to trace the finding in your project.")
    e.add_argument("finding", help="RULE ID (e.g. BE001) or FINDING (FILE:LINE, FILE:LINE:RULE, fingerprint prefix)")
    e.add_argument("--path", default=".", help="project directory (default: current directory)")
    e.add_argument("--format", choices=["text", "json"], default="text")
    e.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")

    cmp = sub.add_parser("compare", help="compare two JSON reports: new, fixed, moved and unchanged findings",
                         description="Compare two reports written with `vibeaudit scan --report json`. A finding whose code "
                                     "moved to another line or file is moved, not new. Exits 0 whatever it finds; gate a "
                                     "build with `vibeaudit scan --baseline` instead.")
    cmp.add_argument("before", metavar="A.json", help="the earlier report")
    cmp.add_argument("after", metavar="B.json", help="the later report")
    cmp.add_argument("--format", choices=["text", "json"], default="text")

    tr = sub.add_parser("test-rule", help="run one rule, built-in or from a plugin, on sample code and say whether it fires",
                        description="Scan SAMPLE and report only what RULE found. Exits 0 when the rule fires and 1 when it "
                                    "does not; with --expect-silent, the other way round, for code that must stay clean.")
    tr.add_argument("rule", metavar="RULE", help="rule id, e.g. BE001 or a plugin's ORG001")
    tr.add_argument("sample", metavar="SAMPLE", help="a file, or a folder for rules that need a whole project")
    tr.add_argument("--plugin", action="append", default=[], metavar="FILE_OR_MODULE", help="load custom rules (runs their code)")
    tr.add_argument("--expect-silent", action="store_true", help="exit 0 when the rule does not fire")
    tr.add_argument("--format", choices=["text", "json"], default="text")

    va = sub.add_parser("validate", help="check the configuration, the policy file, plugins and rule metadata without scanning",
                        description="Check what a scan would load: unknown or wrong settings, disabled rules that do not "
                                    "exist, a missing baseline, the policy file, plugins that do not import, and rules "
                                    "without a title, reason, fix or valid severity, category, CWE or OWASP id. Exits 1 on an error.")
    va.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    va.add_argument("--config", metavar="FILE", help="check this TOML file instead of the project's")
    va.add_argument("--policy", metavar="FILE", help="check this policy file instead of the project's")
    va.add_argument("--plugin", action="append", default=[], metavar="FILE_OR_MODULE", help="check custom rules (runs their code)")
    va.add_argument("--format", choices=["text", "json"], default="text")

    po = sub.add_parser("policy", help="check a scan against a policy file: allowed severities, required rules, coverage")
    po_sub = po.add_subparsers(dest="policy_cmd", required=True)
    pc = po_sub.add_parser("check", help="exit 1 when the project or report breaks the policy",
                           description="Check TARGET against .vibeaudit-policy.toml (or --policy FILE). Keys: "
                                       "allowed_severities, required_rules (ids or categories), min_coverage (percent). "
                                       "Exits 0 when it passes, 1 when it does not, 2 when the policy cannot be read.")
    pc.add_argument("target", nargs="?", default=".", help="project directory to scan, or a JSON report (default: current directory)")
    pc.add_argument("--policy", metavar="FILE", help="policy file (default: .vibeaudit-policy.toml in the project, or in the "
                    "current directory for a report)")
    pc.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")
    pc.add_argument("--plugin", action="append", default=[], metavar="FILE_OR_MODULE", help="load custom rules (runs their code)")
    pc.add_argument("--offline", action="store_true", default=None, help="no registry or vulnerability lookups")
    pc.add_argument("--format", choices=["text", "json"], default="text")

    tx = sub.add_parser("test-exploit", help="build (or --send) a localhost-only, non-destructive proof-of-concept request",
                        description="Build a non-destructive canary proof-of-concept request for FINDING (FILE:LINE, "
                                    "FILE:LINE:RULE or fingerprint prefix). Dry-run by default; --send sends one request "
                                    "only to localhost / 127.0.0.1 / ::1 and never follows redirects.")
    tx.add_argument("finding", help="FILE:LINE, FILE:LINE:RULE or a fingerprint prefix")
    tx.add_argument("--path", default=".", help="project directory (default: current directory)")
    tx.add_argument("--url", default="http://127.0.0.1:8000", help="localhost base URL (127.0.0.1, ::1 or localhost)")
    tx.add_argument("--send", action="store_true", help="send the single non-destructive request to the localhost target")
    tx.add_argument("--format", choices=["text", "json"], default="text")
    tx.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")

    rg = sub.add_parser("regress", help="write security regression tests (pytest or node:test) that fail while a finding is exploitable",
                        description="Turn findings into framework-native regression tests: IDOR, missing auth, SQL and "
                                    "command injection, SSRF, path traversal and XSS. pytest with the test client for "
                                    "Flask, FastAPI and Django; node:test + fetch for Express and Next.js.")
    rg.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    rg.add_argument("--rule", default="", help="only these rules, comma-separated (e.g. AUTH003,BE001)")
    rg.add_argument("--finding", default="", help="only this finding: FILE:LINE, FILE:LINE:RULE or a fingerprint prefix")
    rg.add_argument("--out", metavar="DIR", help="write the test files into DIR (default: print them)")
    rg.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")

    pr = sub.add_parser("probe", help="run non-destructive dynamic checks against your running app (localhost by default)",
                        description="Enumerate the app's routes from the source, then send rate-limited GET/POST probes to "
                                    "the running app: auth bypass, SQL injection (error and time-based), path traversal, "
                                    "reflected XSS, SSRF (local canary), open redirect, CORS, login rate limits and stack "
                                    "traces. Targets localhost / 127.0.0.1 / ::1 only unless --i-own-this-target is given; "
                                    "never follows redirects and sends no destructive payloads.")
    pr.add_argument("--url", default=None, help="base URL of the running app, e.g. http://127.0.0.1:3000")
    pr.add_argument("--supabase", action="store_true",
                    help="check the live Supabase project with its public anon key (read-only GETs, limit=1): which "
                         "tables return rows and which storage buckets are public. URL and key are found in the "
                         "project, or given with --supabase-url/--anon-key; a remote project needs --i-own-this-target")
    pr.add_argument("--supabase-url", default=None, help="the project URL, e.g. https://abcd.supabase.co")
    pr.add_argument("--anon-key", default=None, help="the public anon key (defaults to the one the project ships)")
    pr.add_argument("--mcp-cmd", metavar="CMD",
                    help="inspect a local stdio MCP server's tools/list (read-only) for tool poisoning, "
                         "dangerous capabilities, and rug-pull drift")
    pr.add_argument("--inherit-env", action="store_true",
                    help="with --mcp-cmd: pass this shell's whole environment to the server (default: PATH, HOME, temp, locale)")
    pr.add_argument("--env", action="append", default=[], metavar="NAME",
                    help="with --mcp-cmd: also pass this environment variable to the server (repeatable)")
    pr.add_argument("--pin-hash", metavar="SHA256",
                    help="with --mcp-cmd: expected MCP tools/list manifest SHA-256 hash; fails on mismatch")
    pr.add_argument("--path", default=".", help="project directory whose routes to probe (default: current directory)")
    pr.add_argument("--auth", action="append", default=[], metavar="'HEADER: VALUE'",
                    help="credentials of a signed-in user (e.g. 'Cookie: session=...'); repeat for several headers")
    pr.add_argument("--auth2", action="append", default=[], metavar="'HEADER: VALUE'",
                    help="credentials of a second user, to check that one user cannot read another's records (IDOR)")
    pr.add_argument("--login", metavar="PATH", help="sign-in endpoint (e.g. /api/login) that takes JSON credentials")
    pr.add_argument("--login-json", metavar="JSON", help="credentials of user 1 for --login, e.g. '{\"username\": \"a\", \"password\": \"b\"}'")
    pr.add_argument("--login2-json", metavar="JSON", help="credentials of user 2 for --login (for the IDOR check)")
    pr.add_argument("--login-form", metavar="PATH", help="page with an HTML sign-in form (e.g. /login.php); its hidden "
                                                          "inputs such as CSRF tokens are sent along")
    pr.add_argument("--login-field", action="append", default=[], metavar="NAME=VALUE",
                    help="a field of the --login-form for user 1 (repeat: --login-field username=admin --login-field password=...)")
    pr.add_argument("--login2-field", action="append", default=[], metavar="NAME=VALUE", help="the same for user 2")
    pr.add_argument("--rate", type=float, default=10.0, help="requests per second (default 10)")
    pr.add_argument("--max-requests", type=int, default=2000, help="stop after this many requests (default 2000)")
    pr.add_argument("--i-own-this-target", action="store_true", dest="own",
                    help="allow a host other than localhost; only for systems you own or may test")
    pr.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text")
    pr.add_argument("-o", "--output", default="-", help="write the report here (default: stdout)")
    pr.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")

    vr = sub.add_parser("verify", help="check static findings against your running app: confirmed, refuted or inconclusive",
                        description="Scan the project, then send one targeted, read-only probe per finding to the running "
                                    "app (auth bypass, IDOR and tenant isolation with two synthetic test users, path "
                                    "traversal and SSRF toward local canaries, rate limits, open redirect, CORS) and rank "
                                    "attack paths. Only test systems you own: localhost only unless --allow-host names "
                                    "the target's host; POST/PUT/PATCH/DELETE only with --allow-writes.")
    vr.add_argument("--target", required=True, metavar="URL", help="base URL of the running app, e.g. http://127.0.0.1:5000")
    vr.add_argument("--path", default=".", help="project directory to scan (default: current directory)")
    vr.add_argument("--allow-host", default="", metavar="HOST",
                    help="allow this non-local host (it must be the target's host): a staging app you own")
    vr.add_argument("--allow-writes", action="store_true", help="also send POST, PUT, PATCH and DELETE requests")
    vr.add_argument("--users", metavar="FILE", help='JSON {"user1": {"Header": "value"}, "user2": {...}, "other_tenant": '
                                                    '{...}, "admin": {...}} for synthetic test users (default: '
                                                    "VIBEAUDIT_USER1 / _USER2 / _OTHER_TENANT / _ADMIN)")
    vr.add_argument("--burst", type=int, default=12, help="requests in the rate-limit burst, and again paced as sustained "
                                                          "requests (default 12, at most 30)")
    vr.add_argument("--sustained-gap", type=float, default=1.0, metavar="SECONDS",
                    help="pause between sustained rate-limit requests (default 1, at most 2)")
    vr.add_argument("--rate", type=float, default=10.0, help="requests per second (default 10)")
    vr.add_argument("--max-requests", type=int, default=400, help="stop after this many requests (default 400)")
    vr.add_argument("--format", choices=["text", "json", "html"], default="text")
    vr.add_argument("-o", "--output", default="-", help="write the report here (default: stdout)")
    vr.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")

    r = sub.add_parser("rules", help="list every rule")
    r.add_argument("--format", choices=["text", "json", "md"], default="text")
    r.add_argument("--json", action="store_true", help="shorthand for --format json")

    at = sub.add_parser("attest", help="write an in-toto attestation (SLSA-style predicate) of a JSON scan report: commit, "
                        "vibeaudit version, data bundle hash, policy and pass/fail; `attest verify FILE` checks one")
    atsub = at.add_subparsers(dest="attest_cmd", required=True)
    atc = atsub.add_parser("create", help="(default) attest a report written by `vibeaudit scan --report json:FILE`")
    atc.add_argument("report", help="the JSON report")
    atc.add_argument("-o", "--output", default="vibeaudit.intoto.json", help="where to write the DSSE envelope ('-' for stdout)")
    atc.add_argument("--repo", default=".", help="the git checkout that was scanned (default: .)")
    atc.add_argument("--fail-on", default="high", choices=SEVERITIES[:4] + ["none"],
                     help="the policy: FAILED when a gating finding is at least this severe (default high)")
    atc.add_argument("--sign", choices=["ssh", "sigstore"], default=None,
                     help="ssh: `ssh-keygen -Y sign` with --key; sigstore: `cosign sign-blob` (keyless, or --key). "
                          "Default: VIBEAUDIT_ATTEST_SIGN, else unsigned")
    atc.add_argument("--key", default=None, help="SSH private key, or a cosign key (default: VIBEAUDIT_ATTEST_KEY)")
    atv = atsub.add_parser("verify", help="check an attestation's structure and signature and print its result")
    atv.add_argument("attestation")
    atv.add_argument("--allowed-signers", help="ssh-keygen allowed_signers file (SSH signatures)")
    atv.add_argument("--identity", help="the signer principal in --allowed-signers (SSH signatures)")
    atv.add_argument("--cert-identity", help="expected sigstore certificate identity (keyless signatures)")
    atv.add_argument("--cert-oidc-issuer", help="expected sigstore OIDC issuer (keyless signatures)")
    atv.add_argument("--key", help="cosign public key (cosign key signatures)")
    atv.add_argument("--allow-unsigned", action="store_true", help="read an unsigned attestation (authenticity not checked)")
    atv.add_argument("--commit", help="fail unless the attestation covers this commit")
    atv.add_argument("--require-pass", action="store_true", help="exit 1 when the attested result is FAILED")

    sb = sub.add_parser("sbom", help="dependency inventory (SBOM) from manifests and lockfiles as CycloneDX or SPDX JSON; "
                        "`sbom diff OLD NEW` compares two")
    sbsub = sb.add_subparsers(dest="sbom_cmd", required=True)
    sbc = sbsub.add_parser("create", help="(default) write the SBOM of a project")
    cb = sub.add_parser("cbom", help="cryptography inventory (CycloneDX CBOM): algorithms, key sizes, modes, TLS versions, certificates and "
                        "crypto libraries with file and line")
    for q, formats in ((sbc, ["cyclonedx", "spdx", "text"]), (cb, ["cyclonedx", "text"])):
        q.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
        q.add_argument("--format", choices=formats, default="cyclonedx", help="default: cyclonedx (1.6 JSON)")
        q.add_argument("-o", "--output", default="-", help="write to this file (default: stdout)")
        q.add_argument("--exclude", action="append", default=[], metavar="PATTERN", help="skip files matching this pattern (repeatable)")
        q.add_argument("--config", metavar="FILE", help="read settings from this TOML file, as for scan")
    sbc.add_argument("--osv", action="store_true", help="look up known vulnerabilities on osv.dev (sends package names and versions) and "
                     "include them; without it nothing is sent and the SBOM says they were not looked up")
    sbd = sbsub.add_parser("diff", help="compare two SBOMs (CycloneDX or SPDX JSON): added, removed and changed components, licence changes "
                           "and new vulnerabilities; exit code 1 when there are any")
    sbd.add_argument("old")
    sbd.add_argument("new")
    sbd.add_argument("--fail-on", action="append", choices=["any", "added", "removed", "changed", "licence", "vulnerability", "none"],
                     help="exit 1 only for this kind of change (repeatable; default: any)")
    sbd.add_argument("--format", choices=["text", "json"], default="text")
    sbd.add_argument("-o", "--output", default="-", help="write to this file (default: stdout)")

    dr = sub.add_parser("doctor", help="show vibeaudit health: version, rules, signed threat feed, offline OSV indexes and external scanners")
    dr.add_argument("--format", choices=["text", "json"], default="text")

    ini = sub.add_parser("init", help="create starter .vibeaudit.toml, pre-commit hook and CI workflow and run a first scan")
    ini.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    ini.add_argument("--ci", choices=["github", "gitlab", "circleci", "none"], default="github",
                     help="CI workflow template to create (default: github)")
    ini.add_argument("--no-hook", action="store_true", help="do not create .pre-commit-config.yaml")
    ini.add_argument("--mcp", action="store_true",
                     help="also create .mcp.json (and Cursor/VS Code MCP config files if those folders exist)")
    ini.add_argument("--agent-hooks", action="store_true",
                     help="also create .claude/settings.json with a PostToolUse vibeaudit hook on edited files")
    ini.add_argument("--profile", default=None, choices=list(PROFILES),
                     help="write a starting profile into .vibeaudit.toml (e.g. ai-agent, security, production-quality)")
    ini.add_argument("--no-scan", action="store_true", help="only write starter files without running an initial scan")
    ini.add_argument("--force", action="store_true", help="overwrite existing configuration or workflow files")

    u = sub.add_parser("update", help="refresh package lists, retired model ids and the signed threat feed, or upgrade vibeaudit itself")
    u.add_argument("--self", dest="upgrade_self", action="store_true", help="upgrade the installed package with pip")
    u.add_argument("--export", metavar="FILE",
                   help="write a data bundle for a machine without network (see --osv), instead of refreshing")
    u.add_argument("--osv", metavar="ECOSYSTEMS", default="",
                   help="with --export: also bundle a vulnerability index built from OSV's dumps, e.g. PyPI,npm")
    u.add_argument("--import", dest="import_bundle", metavar="FILE",
                   help="install a bundle made with --export (no network needed); then scan with --offline")
    u.add_argument("--channel", choices=["stable", "canary"],
                   help="take the threat feed from this channel from now on (default: stable)")
    u.add_argument("--freeze", action="store_true", help="pin the installed threat feed: updates leave it as it is")
    u.add_argument("--unfreeze", action="store_true", help="take threat feed updates again")
    u.add_argument("--rollback", action="store_true",
                   help="put the previously installed threat feed back (signature checked again) and freeze it")

    f = sub.add_parser("feedback", help="record that a finding is a false positive or confirmed, list feedback, export pytest cases or suggest auth helpers")
    f.add_argument("verdict", nargs="?", choices=["false-positive", "confirmed", "list", "export", "suggest-helpers"], default="list")
    f.add_argument("rule", nargs="?", help="rule id, for example AUTH001")
    f.add_argument("location", nargs="?", help="FILE:LINE as shown in the report")
    f.add_argument("--note", default="", help="why (kept with the entry)")
    f.add_argument("--path", default=".", help="project directory (default: current directory)")
    f.add_argument("--config", metavar="FILE", help="settings file, as for scan")
    f.add_argument("--plugin", action="append", default=[], metavar="FILE_OR_MODULE",
                   help="load custom rules, as for scan, so their findings can be marked")
    f.add_argument("-o", "--output", default="-", help="for `feedback export`: write generated pytest tests here (default: stdout)")
    return p


def cmd_update(a: argparse.Namespace) -> int:
    from . import updater

    def log(msg: str) -> None:
        print(f"vibeaudit: {msg}")

    if a.upgrade_self:
        return 0 if updater.update_self(log) == 0 else 1
    if a.rollback:
        return updater.rollback_feed(log)
    if a.freeze or a.unfreeze or a.channel:
        if a.freeze and a.unfreeze:
            print("vibeaudit: use --freeze or --unfreeze, not both", file=sys.stderr)
            return 2
        changes = {k: v for k, v in (("channel", a.channel), ("frozen", True if a.freeze else False if a.unfreeze else None))
                   if v is not None}
        if not updater.set_state(**changes):
            print("vibeaudit: could not save the update settings", file=sys.stderr)
            return 1
        log("threat feed: " + ", ".join(f"{k} = {v}" for k, v in changes.items()))
        if a.freeze or not a.channel:
            return 0
    if a.export or a.import_bundle:
        from . import bundle

        try:
            if a.export:
                bundle.export(Path(a.export), [e.strip() for e in a.osv.split(",") if e.strip()], log)
            if a.import_bundle:
                bundle.import_bundle(Path(a.import_bundle), log)
        except (bundle.BundleError, OSError, ValueError) as e:
            print(f"vibeaudit: {e}", file=sys.stderr)
            return 1
        return 0
    if a.osv:
        print("vibeaudit: --osv goes with --export", file=sys.stderr)
        return 2
    return 0 if updater.update_data(log) == 0 else 1


def cmd_feedback(a: argparse.Namespace) -> int:
    from . import feedback

    root = Path(a.path)
    if not root.is_dir():
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    if a.verdict == "export":
        code = feedback.export_tests(root)
        if not code:
            print("vibeaudit: no feedback recorded in .vibeaudit/feedback.json", file=sys.stderr)
            return 1
        if a.output == "-":
            write_raw(code)
        else:
            _write_output(a.output, code)
            print(f"vibeaudit: wrote feedback tests to {a.output}", file=sys.stderr)
        return 0
    if a.verdict == "suggest-helpers":
        out = feedback.suggest_auth_helpers(root, a.config)
        if not out["candidates"]:
            print("no recurring auth helper candidates found in false-positive feedback")
            return 0
        for c in out["candidates"]:
            print(f"{c['name']:24} {c['count']} false-positive routes  ({', '.join(c['locations'][:3])})")
        if out["diff"]:
            print("\nProposed .vibeaudit.toml update:")
            write_raw(out["diff"])
        return 0
    if a.verdict == "list":
        entries = feedback.load(root)
        noisy = feedback.noisy_rules(root)
        for e in entries:
            note = f"  ({printable(str(e.get('note')))})" if e.get("note") else ""
            print(f"{printable(str(e['verdict'])):15} {printable(str(e.get('rule', '?'))):8} {printable(str(e.get('file', '?')))}:{e.get('line', '?')}{note}")
        for rule, counts in feedback.summary(root).items():
            demoted = f"  [demoted to preview: {noisy[rule][2]:.0%} FP]" if rule in noisy else ""
            print(f"{rule}: {counts['false-positive']} false positive, {counts['confirmed']} confirmed{demoted}")
        if not entries:
            print("no feedback recorded")
        return 0
    file, _, line = (a.location or "").rpartition(":")
    if not a.rule or not file or not line.isdigit():
        print("vibeaudit: usage: vibeaudit feedback false-positive|confirmed RULE FILE:LINE [--note TEXT]", file=sys.stderr)
        return 2
    from . import plugins

    for spec in a.plugin:
        try:
            plugins.load(spec)
        except Exception as e:  # noqa: BLE001 - any import failure is a usage error here
            print(f"vibeaudit: cannot load plugin {spec}: {type(e).__name__}: {e}", file=sys.stderr)
            return 2
    try:
        entry = feedback.record(root, a.rule, file, int(line), a.verdict, a.note, a.config)
    except ConfigError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    if entry is None:
        print(f"vibeaudit: no {a.rule.upper()} finding at {file}:{line}", file=sys.stderr)
        return 1
    print(f"recorded {a.verdict} for {entry['rule']} at {entry['file']}:{entry['line']} in {root / feedback.FILE}")
    return 0


def cmd_explain(a: argparse.Namespace) -> int:
    import re
    from . import explain
    from .config import project_options
    from .scanner import scan

    candidate = a.finding.strip().upper()
    if re.fullmatch(r"[A-Z]+\d+", candidate) and candidate in RULES:
        info = explain.explain_rule(candidate)
        if info is None:
            return 1
        if a.format == "json":
            print(json.dumps(info, indent=2))
        else:
            print(explain.render_rule(info))
        return 0
    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    try:
        opts = project_options(a.path, a.config, offline=True, external="none", min_severity="info", include_preview=True)
    except ConfigError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    res = scan(a.path, opts)
    chosen = explain.select(res.findings, a.finding)
    if not chosen:
        print(f"vibeaudit: no rule or finding matches {a.finding!r} (use a rule id from `vibeaudit rules`, or FILE:LINE, "
              "FILE:LINE:RULE or a fingerprint prefix from `vibeaudit scan`; --path names the project)", file=sys.stderr)
        return 1
    out = []
    for f in chosen[:10]:
        try:
            text = read_confined_bytes(Path(res.root), Path(f.file), 5 * 1024 * 1024).decode("utf-8", errors="replace").replace("\r\n", "\n")
        except (OSError, PermissionError, ValueError):
            text = ""
        out.append(explain.explain(f, text))
    if a.format == "json":
        print(json.dumps(out, indent=2))
    else:
        print("\n\n".join(explain.render(e) for e in out))
    return 0


def cmd_test_exploit(a: argparse.Namespace) -> int:
    from . import explain, exploit
    from .config import project_options
    from .scanner import scan

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    try:
        opts = project_options(a.path, a.config, offline=True, external="none", min_severity="info", include_preview=True)
    except ConfigError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    res = scan(a.path, opts)
    chosen = explain.select(res.findings, a.finding)
    if not chosen:
        print(f"vibeaudit: no finding matches {a.finding!r}", file=sys.stderr)
        return 1
    results = []
    try:
        for f in chosen[:5]:
            poc = exploit.build_poc(f, res.routes, a.url)
            if a.send:
                poc = exploit.send_poc(poc)
            results.append(poc)
    except exploit.ExploitError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    if a.format == "json":
        print(json.dumps(results, indent=2))
    else:
        print("\n\n".join(exploit.render_text(p) for p in results))
    return 0


def cmd_regress(a: argparse.Namespace) -> int:
    from . import explain, regress
    from .config import project_options
    from .scanner import scan

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    try:
        opts = project_options(a.path, a.config, offline=True, external="none", min_severity="info", include_preview=True)
    except ConfigError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    res = scan(a.path, opts)
    found = explain.select(res.findings, a.finding) if a.finding else res.findings
    rules = {r.strip().upper() for r in a.rule.split(",") if r.strip()}
    found = [f for f in found if not rules or f.rule_id in rules]
    files = regress.build(a.path, found, res.routes, a.out)
    if not files:
        print("vibeaudit: no finding of a class with a regression test (" + ", ".join(regress.COVERED) + ")", file=sys.stderr)
        return 1
    for name, text in files.items():
        if a.out:
            try:
                dest = _write_regress_file(a.out, name, text)
            except (OSError, PermissionError, ValueError) as e:
                print(f"vibeaudit: {printable(str(e))}", file=sys.stderr)
                return 2
            print(f"wrote {printable(str(dest))}")
        else:
            print(f"# ---- {printable(name)}\n{text}")
    return 0


def cmd_attest(a: argparse.Namespace) -> int:
    from . import attest

    try:
        if a.attest_cmd == "verify":
            env = loads_json(read_bounded_bytes(Path(a.attestation), attest.MAX_ATTESTATION_BYTES * 2).decode("utf-8"))
            stmt, checked = attest.verify(env, a.allowed_signers, a.identity, a.cert_identity, a.cert_oidc_issuer,
                                          a.key, a.allow_unsigned)
            pred = stmt["predicate"]
            commit = pred.get("commit", {}).get("sha", "")
            if a.commit and not commit.startswith(a.commit):
                raise attest.AttestError(f"the attestation covers commit {commit}, not {a.commit}")
            for line in checked:
                print(f"verified: {printable(line)}")
            print(f"{printable(pred['verificationResult'])}: {printable(str(pred.get('resourceUri', '')))} scanned by vibeaudit "
                  f"{printable(str(pred.get('verifier', {}).get('version', {}).get('vibeaudit', '?')))} with fail_on="
                  f"{printable(str(pred.get('policy', {}).get('content', {}).get('fail_on', '?')))} "
                  f"(data bundle {printable(str(pred.get('dataBundle', {}).get('sha256', ''))[:16])}...)")
            return 1 if a.require_pass and pred["verificationResult"] != "PASSED" else 0
        stmt = attest.statement(Path(a.report), Path(a.repo), a.fail_on)
        sign = a.sign or os.environ.get("VIBEAUDIT_ATTEST_SIGN") or None
        env = attest.envelope(stmt, sign, a.key or os.environ.get("VIBEAUDIT_ATTEST_KEY") or None)
    except (OSError, ValueError, attest.AttestError) as e:
        print(f"vibeaudit: attest: {e}", file=sys.stderr)
        return 2
    text = json.dumps(env, indent=2) + "\n"
    if a.output == "-":
        sys.stdout.write(text)
    else:
        _write_output(a.output, text)
    result = stmt["predicate"]["verificationResult"]
    print(f"vibeaudit: wrote {a.output if a.output != '-' else 'attestation'}: {result} at "
          f"{stmt['predicate']['commit']['sha'][:12]}" + ("" if env["signatures"] else
          " (UNSIGNED: pass --sign ssh --key KEY or --sign sigstore to sign it)"), file=sys.stderr)
    return 0


def cmd_doctor(a: argparse.Namespace) -> int:
    from . import doctor

    info = doctor.report()
    if a.format == "json":
        print(json.dumps(info, indent=2))
    else:
        sys.stdout.write(doctor.render_text(info))
    return 0


def cmd_init(a: argparse.Namespace) -> int:
    from . import init
    from .config import project_options
    from .scanner import scan

    root = Path(a.path)
    if not root.is_dir():
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    out = init.run(root, ci=a.ci, hook=not a.no_hook, force=a.force, mcp=a.mcp, agent_hooks=a.agent_hooks,
                   profile=getattr(a, "profile", None))
    if out["stack"]:
        print(f"vibeaudit init: stack {', '.join(out['stack'])}")
    if out.get("languages"):
        print("  analyzers: " + ", ".join(f"{k} ({v})" for k, v in out["languages"].items()))
    if out.get("recommended_profile") and not getattr(a, "profile", None) and ".vibeaudit.toml" in out["created"]:
        print(f"  profile: {out['recommended_profile']} (picked from the stack; change it in .vibeaudit.toml)")
    for rel in out["created"]:
        print(f"  created {rel}")
    for item in out["skipped"]:
        print(f"  kept    {item['file']} ({item['reason']})")
    if not a.no_scan:
        try:
            opts = project_options(str(root), offline=True, external="none")
        except ConfigError as e:
            print(f"vibeaudit: {e}", file=sys.stderr)
            return 2
        res = scan(str(root), opts)
        color = not os.environ.get("NO_COLOR") and sys.stdout.isatty()
        sys.stdout.write("\n" + render_text(res, color, cli_path=a.path))
    if ".pre-commit-config.yaml" in out["created"]:
        print("\nTo finish: commit the created files, and run `pre-commit install` to turn on the hook "
              "(https://pre-commit.com).")
    return 0


def cmd_rules(fmt: str) -> int:
    rules = sorted(RULES.values(), key=lambda r: (list(CATEGORIES).index(r.category), r.id))
    if fmt == "json":
        print(json.dumps([dict(r.__dict__, confidence=confidence(r.id), known_limitations=known_limitations(r.id))
                          for r in rules], indent=2))
    elif fmt == "md":
        print("| ID | Severity | Category | Rule | References |\n| --- | --- | --- | --- | --- |")
        for r in rules:
            refs = ", ".join(x for x in (r.cwe, r.owasp) if x)
            print(f"| {r.id} | {r.severity} | {CATEGORIES[r.category]} | {r.title}{'' if r.maturity == 'stable' else f' ({r.maturity})'} | {refs} |")
    else:
        for r in rules:
            print(f"{r.id:8} {r.severity:9} {r.category:13} {r.title}{'' if r.maturity == 'stable' else f' ({r.maturity})'}")
    return 0


def _merge_auth(dst: dict, src: dict) -> None:
    """Merge auth headers into `dst`, joining multiple `Cookie` headers instead of overwriting."""
    for k, v in src.items():
        if k.lower() == "cookie":
            ck = next((ek for ek in dst if ek.lower() == "cookie"), "Cookie")
            dst[ck] = f"{dst[ck]}; {v}" if dst.get(ck) else v
        else:
            dst[k] = v


def _probe_supabase(a: argparse.Namespace) -> int:
    from . import report, supaprobe
    from .files import Project
    from .report import Result
    from .rules import RULES

    project = Project(Path(a.path)) if os.path.isdir(a.path) else None
    found_url, found_key, tables = supaprobe.discover(project) if project is not None else (None, None, [])
    url, key = a.supabase_url or found_url, a.anon_key or found_key
    if not url or not key:
        print("vibeaudit: no Supabase URL or anon key found in the project; pass --supabase-url and --anon-key",
              file=sys.stderr)
        return 2
    host = urllib.parse.urlsplit(url).hostname or ""
    if host not in ("localhost", "127.0.0.1", "::1") and not a.own:
        print(f"vibeaudit: {host} is a remote project; pass --i-own-this-target to confirm it is yours", file=sys.stderr)
        return 2
    try:
        prober = supaprobe.SupabaseProbe(url, key, rate=a.rate, max_requests=a.max_requests)
    except ValueError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    found = prober.run(tables)
    for f in found:
        rule = RULES.get(f.rule_id)
        if rule is not None:
            f.title, f.category, f.severity = rule.title, rule.category, f.severity or rule.severity
            f.why, f.fix, f.cwe, f.owasp = rule.why, rule.fix, rule.cwe, rule.owasp
        f.compute_fingerprint()
    info = supaprobe.summary(found, len(set(tables + supaprobe.COMMON_TABLES)))
    out = Result(url, found, {"files_scanned": 1, "notes": [], "probe": {"mode": "supabase", **info}}, [])
    if a.format == "text":
        lines = [f"vibeaudit probe (supabase): {info['tables_tried']} tables tried, {info['exposed_tables']} readable "
                 f"with the anon key, {info['public_buckets']} public buckets"]
        lines += [f"  [{f.severity.upper()}] {f.rule_id} {f.message}" for f in found]
        text = "\n".join(lines) + "\n"
        if a.output == "-":
            sys.stdout.write(text)
        else:
            _write_output(a.output, text)
    else:
        report.write_report(out, a.format, a.output)
    return 1 if any(f.severity in ("critical", "high") for f in found) else 0


def cmd_agents(a: argparse.Namespace) -> int:
    from . import agentmap, agentreport, attackgraph
    from .config import project_options
    from .files import Project
    from .scanner import scan

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    if a.format == "html" and not (a.security or a.simulate):
        print("vibeaudit: agents --format html needs --security or --simulate TOOL", file=sys.stderr)
        return 2
    inv = agentmap.inventory(Project(Path(a.path)))
    data: Any = inv
    bad = bool(inv["chains"])
    if a.simulate:
        data, bad = agentreport.simulate(inv, a.simulate), False
        if not data:
            names = sorted({t["name"] for t in inv["tools"]})  # type: ignore[attr-defined]
            print(f"vibeaudit: no agent tool named {a.simulate!r}; found: {', '.join(names) or 'none'}", file=sys.stderr)
            return 2
        text = agentreport.render_simulation(data, a.format)
    elif a.security:
        try:
            opts = project_options(a.path, offline=True, external="none", min_severity="info", include_preview=True)
        except ConfigError as e:
            print(f"vibeaudit: {e}", file=sys.stderr)
            return 2
        res = scan(a.path, opts)
        data = agentreport.build(res.root, inv, res.findings, attackgraph.build(res.findings, res.routes))
        bad = any(f["severity"] in ("critical", "high") for s in data["sections"] for f in s["findings"])
        text = agentreport.render(data, a.format)
    else:
        text = agentmap.render_tree(inv) if a.tree else agentmap.render(inv)
    if a.format == "json":
        text = json.dumps(data, indent=2) + "\n"
    if a.output == "-":
        sys.stdout.write(text)
    else:
        _write_output(a.output, text)
    return 1 if bad else 0


def cmd_probe(a: argparse.Namespace) -> int:
    from . import mcp_probe, mcppin, probe, report
    from .config import project_options
    from .exploit import ExploitError
    from .report import Result
    from .rules import RULES
    from .scanner import scan

    if getattr(a, "supabase", False):
        return _probe_supabase(a)
    if bool(a.url) == bool(a.mcp_cmd):
        print("vibeaudit: pass either --url or --mcp-cmd (not both)", file=sys.stderr)
        return 2
    if a.mcp_cmd:
        tokens = shlex.split(a.mcp_cmd, posix=(os.name != "nt"))
        if os.name == "nt":
            tokens = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'") else t for t in tokens]
        try:
            print(mcppin.RUN_WARNING, file=sys.stderr)
            info = mcp_probe.probe_stdio(tokens, pin_hash=a.pin_hash, inherit_env=a.inherit_env, pass_env=tuple(a.env))
        except mcp_probe.McpProbeError as e:
            print(f"vibeaudit: {e}", file=sys.stderr)
            return 2
        found = list(info["findings"])
        for f in found:
            rule = RULES.get(f.rule_id)
            if rule is not None:
                f.title, f.category, f.severity = rule.title, rule.category, f.severity or rule.severity
                f.why, f.fix, f.cwe, f.owasp, f.preview = rule.why, rule.fix, rule.cwe, rule.owasp, rule.preview
            f.compute_fingerprint()
        mcp_meta = {
            "files_scanned": max(1, int(info["tools_count"])),
            "notes": [],
            "probe": {
                "mode": "mcp",
                "server": info["server"],
                "tools_count": info["tools_count"],
                "manifest_hash": info["manifest_hash"],
                "pin_note": info.get("pin_note", ""),
                "unverified_protection_claims": info.get("unverified_protection_claims", []),
                "stderr_truncated": info.get("stderr_truncated", False),
                "tools": info["tools"],
            },
        }
        out = Result(info["server"], found, mcp_meta, [])
        if a.format == "text":
            lines = [
                f"vibeaudit probe (mcp): {info['tools_count']} tools, {len(found)} findings, manifest_hash {info['manifest_hash']}"
            ]
            lines += [f"  [{f.severity.upper()}] {f.rule_id} {printable(f.file)} - {printable(f.message)}" for f in found]
            text = "\n".join(lines) + "\n"
            if a.output == "-":
                sys.stdout.write(text)
            else:
                _write_output(a.output, text)
        else:
            report.write_report(out, a.format, a.output)
        return 1 if found else 0

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    try:
        opts = project_options(a.path, a.config, offline=True, external="none", min_severity="info", include_preview=True)
        target = probe.Target(a.url, a.own, a.rate, a.max_requests)
        auth = probe.parse_auth(a.auth)
        auth2 = probe.parse_auth(a.auth2)
        if a.login:  # sign in for the session headers: a bearer token or the cookies the answer sets
            if a.login_json:
                _merge_auth(auth, probe.login(target, a.login, a.login_json))
            if a.login2_json:
                _merge_auth(auth2, probe.login(target, a.login, a.login2_json))
        if a.login_form:  # an HTML sign-in form: hidden inputs (CSRF tokens) are carried, cookies kept
            if a.login_field:
                _merge_auth(auth, probe.login_form(target, a.login_form, probe.parse_fields(a.login_field)))
            if a.login2_field:
                _merge_auth(auth2, probe.login_form(target, a.login_form, probe.parse_fields(a.login2_field)))
    except (ConfigError, ExploitError) as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    res = scan(a.path, opts)
    try:
        from .files import Project

        project = Project(Path(a.path), opts.excludes, opts.max_file_bytes, ignore_file=not opts.no_config)
        routes = res.routes + probe.plain_php_routes(project, res.routes) + probe.openapi_routes(project, res.routes)
        prober = probe.Prober(target, routes, auth, auth2, probe.system_prompts(project))
        found = prober.run()
    except ExploitError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    for f in found:
        rule = RULES.get(f.rule_id)
        if rule is not None:
            f.title, f.category, f.severity = rule.title, rule.category, f.severity or rule.severity
            f.why, f.fix, f.cwe, f.owasp, f.preview = rule.why, rule.fix, rule.cwe, rule.owasp, rule.preview
        f.compute_fingerprint()
    confirmed = probe.merge(res.findings, found)
    shown = [f for f in confirmed if f.confirmed]
    info = {"url": a.url, "requests": target.sent, "routes": len(routes), "confirmed": len(shown),
            "tls_verified": target.tls_verified}
    if target.tls_warning:
        info["tls_warning"] = target.tls_warning
    if auth:
        info["auth"] = "did not take effect" if prober.auth_failed else "took effect"
    if prober.auth_failed:  # a silent failure would read as a clean, signed-in run
        print(f"vibeaudit: WARNING: authentication did not take effect: {prober.authed[1]} of {prober.authed[0]} "
              "signed-in requests were sent back to sign in (302 to a login page, 401 or 403). Check --auth / --login.",
              file=sys.stderr)
    meta = dict(res.meta, probe=info)
    if target.tls_warning:
        meta["notes"] = list(meta.get("notes", [])) + [target.tls_warning]
    out = Result(res.root, shown, meta, routes)
    if a.format == "text":
        lines = [f"vibeaudit probe: {target.sent} requests to {a.url}, {len(routes)} routes, {len(shown)} confirmed"]
        if target.tls_warning:
            lines.append(f"  WARNING: {target.tls_warning}")
        if prober.auth_failed:
            lines.append("  WARNING: authentication did not take effect; signed-in checks did not run as signed in")
        lines += [f"  {f.rule_id} {printable(f.file)}:{f.line}  {printable(str(f.confirmed))}" for f in shown]
        text = "\n".join(lines) + "\n"
        if a.output == "-":
            sys.stdout.write(text)
        else:
            _write_output(a.output, text)
    else:
        report.write_report(out, a.format, a.output)
    return 1 if shown else 0


def cmd_verify(a: argparse.Namespace) -> int:
    from . import attackgraph, verify
    from .exploit import ExploitError
    from .config import project_options
    from .scanner import scan

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    try:
        target = verify.make_target(a.target, a.allow_host, a.allow_writes, a.rate, a.max_requests)
        users = verify.load_users(a.users)
        opts = project_options(a.path, a.config, offline=True, external="none", min_severity="info", include_preview=True)
    except (ConfigError, ExploitError) as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    res = scan(a.path, opts)
    counts = verify.Verifier(target, res.routes, users["user1"], users["user2"], a.burst, admin=users["admin"],
                             other_tenant=users["other_tenant"], sustained_gap=a.sustained_gap).run(res.findings)
    graph = attackgraph.build(res.findings, res.routes)
    info = {"target": a.target, "requests": target.sent, "allow_writes": a.allow_writes,
            "users": sorted(k for k, v in users.items() if v),
            **counts}
    meta = dict(res.meta, verify=info, attack_graph=graph)
    out = Result(res.root, res.findings, meta, res.routes)
    if a.format == "text":
        lines = [f"vibeaudit verify: {target.sent} requests to {a.target}: {counts['dynamically_confirmed']} confirmed, "
                 f"{counts['dynamically_refuted']} refuted, {counts['inconclusive']} inconclusive, "
                 f"{counts['not_tested']} not tested (no probe)"]
        for f in res.findings:
            v = f.verification or {}
            if v.get("status") not in (None, "static", "not_tested"):
                extra = f" (missing: {v['missing']})" if v.get("missing") else f" ({v['scope']})" if v.get("scope") else ""
                lines.append(f"  {v['status']:22} {f.rule_id} {f.file}:{f.line}  {v.get('reason', '')}{extra}")
        if graph["paths"]:
            lines.append(f"Attack paths ({len(graph['paths'])}, ranked; candidates unless verified):")
            lines += [f"  {p['rank']}. [{p['severity'].upper()}] {p['title']}" for p in graph["paths"][:5]]
        text = "\n".join(lines) + "\n"
        if a.output == "-":
            sys.stdout.write(text)
        else:
            _write_output(a.output, text)
    else:
        write_report(out, a.format, a.output)
    return 1 if counts["dynamically_confirmed"] else 0


def cmd_routes(a: argparse.Namespace) -> int:
    from . import routematrix
    from .files import Project
    from .scanner import scan

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    from .config import project_options

    try:
        opts = project_options(a.path, offline=True, external="none")
    except ConfigError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    opts.excludes += a.exclude
    project = Project(Path(a.path), opts.excludes, opts.max_file_bytes, ignore_file=not opts.no_config)
    res = scan(a.path, opts, project)
    rows = routematrix.build(res.routes, project, opts.public_paths)
    flagged = sum(1 for r in rows if r["anomalies"])
    code = 1 if a.fail_on_anomaly and flagged else 0
    if a.format in ("json", "sarif"):
        print(json.dumps(rows if a.format == "json" else routematrix.sarif(rows), indent=2))
        return code

    def auth(r: dict) -> str:
        return "public" if r["auth"] == "n/a" else r["auth"]

    def cell(r: dict, check: str) -> str:
        c = r["controls"][check]
        ev = c["evidence"]
        if isinstance(ev, dict):  # an owner check: the comparison or scoped query, and whether it restricts
            ev = f"{ev['expression']}; restricts: {ev['restricts']}" if ev.get("expression") else None
        extra = "; ".join(str(x) for x in (c["via"], ev) if x)
        return f"{c['state']} ({extra})" if extra else c["state"]

    if a.format == "md":
        print("| Method | Path | Auth | Rate limit | Validation | Owner check | Writes | AI call | Location | Anomalies |\n"
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for r in rows:
            print(f"| {'/'.join(r['methods'])} | `{_md_cell(r['path'])}` | {_md_cell(cell(r, 'auth'))} | {_md_cell(cell(r, 'rate_limit'))} | "
                  f"{_md_cell(cell(r, 'validation'))} | {_md_cell(cell(r, 'owner_check'))} | {'yes' if r['writes_data'] else 'no'} | "
                  f"{'yes' if r['calls_llm'] else 'no'} | {_md_cell(r['file'])}:{r['line']} | {_md_cell('; '.join(r['anomalies']) or '')} |")
        return code
    width = max([len(r["path"]) for r in rows] + [4])
    print(f"{'METHOD':10} {'PATH':{width}}  {'AUTH':11}  {'LIMIT':11}  {'VALID':11}  {'OWNER':11}  WRITES  AI   LOCATION")
    for r in rows:
        print(f"{'!' if r['anomalies'] else ' '}{'/'.join(r['methods']):9} {printable(r['path']):{width}}  {auth(r):11}  "
              f"{r['rate_limit']:11}  {r['validation']:11}  {r['owner_check']:11}  {'yes' if r['writes_data'] else 'no':6}  "
              f"{'yes' if r['calls_llm'] else 'no':3}  {printable(r['file'])}:{r['line']}")
        for an in r["anomalies"]:
            print(f"    ! {printable(an)}")
    print(f"\n{len(rows)} routes; {flagged} with anomalies (marked !).")
    return code


def cmd_map(a: argparse.Namespace) -> int:
    from . import mapview, repomap
    from .config import project_options

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    if not mapview.MIN_BUDGET <= a.budget <= mapview.MAX_BUDGET:
        print(f"vibeaudit: --budget must be between {mapview.MIN_BUDGET} and {mapview.MAX_BUDGET}", file=sys.stderr)
        return 2
    try:
        opts = project_options(a.path, offline=True, external="none")
    except ConfigError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    opts.excludes += a.exclude
    doc = repomap.build(a.path, opts)
    found = mapview.answer(doc, a.symbol, a.file, a.between)
    if a.format == "json":
        text = json.dumps(doc if found is None else found, indent=1) + "\n"
    else:
        view = mapview.View(doc)
        text = view.overview(a.budget) if found is None else view.render(found, a.budget)
    if a.output:
        _write_output(a.output, text)
    else:
        sys.stdout.write(text)
    return 0 if found is None or found["status"] in ("found", "no_path") else 1


def write_raw(text: str) -> None:
    """Write a diff byte for byte: text-mode stdout on Windows would turn every LF into CRLF."""
    buf = getattr(sys.stdout, "buffer", None)
    if buf is None:
        sys.stdout.write(text)
        return
    sys.stdout.flush()
    buf.write(text.encode("utf-8"))
    buf.flush()


def cmd_impact(a: argparse.Namespace) -> int:
    from . import impact
    from .gitdiff import DiffError

    try:
        rep = impact.build(a.path, a.base)
    except (DiffError, ConfigError) as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    text = impact.to_json(rep) if a.format == "json" else impact.to_markdown(rep)
    if a.output:
        _write_output(a.output, text + chr(10))
    else:
        print(text)
    return 1 if a.fail_on_weakened and impact.weakened(rep) else 0


def cmd_claims(a: argparse.Namespace) -> int:
    from . import claims
    from .config import project_options
    from .files import Project
    from .scanner import scan

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    try:
        opts = project_options(a.path, a.config, offline=True, external="none")
    except ConfigError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    res = scan(a.path, opts)
    found = claims.check(Project(Path(a.path), opts.excludes, opts.max_file_bytes), res.findings)
    if a.format == "json":
        print(json.dumps([fd.as_dict() for fd in found], indent=2))
    else:
        for fd in found:
            print(f"{fd.status.upper():<13} {fd.claim:<18} {printable(fd.file)}:{fd.line}  {printable(fd.text)}")
            for label, items in (("test", fd.tests), ("code", fd.code), ("contradicted by", fd.contradictions)):
                for x in items or []:
                    print(f"{'':<14}{label}: {printable(str(x))}")
        counts = {s: sum(fd.status == s for fd in found) for s in ("supported", "unsupported", "contradicted")}
        print(f"vibeaudit: {len(found)} claims: " + ", ".join(f"{n} {s}" for s, n in counts.items()), file=sys.stderr)
    bad = {"contradicted"} | ({"unsupported"} if a.fail_on == "unsupported" else set())
    return 1 if a.fail_on and any(fd.status in bad for fd in found) else 0


def cmd_fix(a: argparse.Namespace) -> int:
    from . import fix, prove
    from .config import project_options

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    rules = [r.strip().upper() for spec in a.rule for r in spec.split(",") if r.strip()]
    unknown = [r for r in rules if r not in RULES]
    if unknown:
        print(f"vibeaudit: unknown rule: {', '.join(unknown)}", file=sys.stderr)
        return 2
    try:
        opts = project_options(a.path, a.config, offline=True, external="none")
    except ConfigError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    if a.verify and not a.apply:
        print("vibeaudit: --verify requires --apply", file=sys.stderr)
        return 2
    if a.no_verify and (a.verify or a.test or not a.apply):
        print("vibeaudit: --no-verify goes with --apply alone, not with --verify or --test", file=sys.stderr)
        return 2
    typo = [r for spec in a.approve for r in spec.split(",") if r.strip() and r.strip().upper() not in {*fix.HIGH_IMPACT, "ALL"}]
    if typo:
        print(f"vibeaudit: --approve takes {', '.join(sorted(fix.HIGH_IMPACT))} or all, not {', '.join(typo)}", file=sys.stderr)
        return 2
    verify = a.apply and not a.no_verify
    root = Path(a.path)

    def write_fix_report(verified: Optional[dict] = None) -> bool:
        if not a.report:
            return True
        text = json.dumps(fix.report(plan, verified, a.apply), indent=2) + "\n"
        if a.report == "-":
            sys.stdout.write(text)
            return True
        try:
            _write_output(a.report, text)
        except OSError as e:
            print(f"vibeaudit: cannot write the report: {e}", file=sys.stderr)
            return False
        return True
    max_tokens = fix.MAX_OUTPUT_TOKENS
    if getattr(a, "max_tokens", None) is not None:
        if a.max_tokens <= 0:
            print("vibeaudit: --max-tokens must be a positive integer", file=sys.stderr)
            return 2
        max_tokens = a.max_tokens
    opts.excludes += a.exclude
    plan = fix.plan(a.path, rules, opts, max_tokens=max_tokens)
    if a.apply:
        for rule in fix.refused(plan, a.approve):
            why = f"high impact ({fix.HIGH_IMPACT[rule]}): review the diff, then pass --approve {rule}"
            plan.hold({rule}, why)
    proofs: List[prove.Proof] = []
    if getattr(a, "prove", False) and plan.changes:
        if not prove.consent(prove.commands(Path(a.path), plan), a.allow_exec):
            return 2
        proofs = prove.prove_plan(Path(a.path), plan)
        for p in proofs:
            extra = f" ({p.test_file})" if p.status == "proved" else f": {p.detail}" if p.detail else ""
            print(f"vibeaudit: prove {p.rule} {p.file}: {p.status}{extra}", file=sys.stderr)
        print("vibeaudit: prove: " + ", ".join(f"{sum(p.status == s for p in proofs)} {s}"
                                              for s in ("proved", "not-proved", "no test template")), file=sys.stderr)
        if a.apply:
            prove.keep_proved(plan, proofs)
    proved = {(p.file, p.rule) for p in proofs if p.status == "proved"}
    for f in plan.fixed:
        if (f.file, f.rule_id) in proved:
            f.fix_validation = {"status": "proposed", "reason": "its regression test fails on the old code and passes on the new",
                                "proved": True, "tests": None}
    if verify and plan.changes:
        fix.snapshot(plan, opts)
        if any(c.file.lower().endswith(fix.JS_FIX_EXTS) for c in plan.changes):
            plan.tsc_before = fix.typecheck(root, a.allow_exec)[1]
        if a.test:
            plan.tests_before = fix.run_tests(root, a.test)[0]
    if not a.quiet:
        for c in plan.changes:
            print(f"vibeaudit: syntax check {c.file}: {c.check}", file=sys.stderr)
    if a.apply:
        written = plan.apply()
        for rel in written:
            print(f"vibeaudit: fixed {rel}", file=sys.stderr)
        tests_written = prove.write_tests(Path(a.path), [p for p in proofs if p.file in written]) if proofs else []
        for rel in tests_written:
            print(f"vibeaudit: added regression test {rel}", file=sys.stderr)
    elif a.report != "-":
        write_raw(plan.diff() + (prove.test_diff(proofs) if proofs else ""))
    fixable = [(f, r) for f, r in plan.skipped if f.rule_id in fix.FIXERS]
    if not a.quiet:
        for f, reason in fixable:
            print(f"vibeaudit: not fixed: {f.rule_id} {f.file}:{f.line}: {reason}", file=sys.stderr)
    verb = "applied" if a.apply else "proposed"
    print(f"vibeaudit: {len(plan.fixed)} fixes {verb} in {len(plan.changes)} files; {len(fixable)} findings of fixable "
          f"rules could not be rewritten; {len(plan.skipped) - len(fixable)} findings have no codemod.", file=sys.stderr)
    if any(f.rule_id == "LLM011" for f in plan.fixed):
        print("vibeaudit: note: LLM011 fixes fall back to None/null on invalid JSON; review callers to handle the fallback.",
              file=sys.stderr)
    ver = None
    if verify and plan.written:
        try:
            ver = fix.verify_plan(root, plan, opts, test_cmd=a.test, proved=proved, allow_exec=a.allow_exec)
        except BaseException:
            for rel in tests_written:
                _safe_unlink_confined(root, rel)
            raise
        for r in ver["results"]:
            f = r["finding"]
            print(f"vibeaudit: {r['status']}: {f.rule_id} {f.file}:{f.line}: {r['reason']}", file=sys.stderr)
        print("vibeaudit: checks: " + "; ".join(f"{k}: {v}" for k, v in ver["checks"].items()), file=sys.stderr)
        if ver["ok"]:
            n = sum(r["status"] == "validated" for r in ver["results"])
            print(f"vibeaudit: verify passed ({n} validated, {len(ver['results']) - n} pattern-removed-only, 0 introduced).",
                  file=sys.stderr)
        else:
            for rel in tests_written:  # the fix was rolled back, so its test would fail
                _safe_unlink_confined(root, rel)
            print(f"vibeaudit: verify failed ({len(ver['remaining'])} remaining, {len(ver['introduced'])} introduced, type check {ver['checks']['type check']}, tests {ver['checks']['tests']}); rolled back {len(ver['rolled_back_files'])} files.",
                  file=sys.stderr)
            for g in ver["introduced"][:10]:
                print(f"vibeaudit: new finding after the fix: {g['rule_id']} {g['file']}:{g['line']}: {g['message']}", file=sys.stderr)
            write_fix_report(ver)
            return 1
    if not write_fix_report(ver):
        return 2
    if a.llm:
        from .llm import LLMError, Provider

        try:
            provider = Provider(a.llm, a.llm_model)
        except LLMError as e:
            print(f"vibeaudit: {e}", file=sys.stderr)
            return 2
        text, n = fix.patches(Path(a.path), plan.skipped, provider, max(0, a.llm_max_requests),
                              lambda m: print(f"vibeaudit: {m}", file=sys.stderr))
        if n:
            _write_output(a.patch, text)
            print(f"vibeaudit: wrote {n} model-generated patches to {a.patch}; review it, then `git apply {a.patch}`",
                  file=sys.stderr)
        else:
            print("vibeaudit: the model produced no usable patch", file=sys.stderr)
    return 0


def cmd_compare(a: argparse.Namespace) -> int:
    from . import compare

    reports = []
    for path in (a.before, a.after):
        try:
            reports.append(compare.read_report(path))
        except (OSError, ValueError) as e:
            print(f"vibeaudit: cannot read {path}: {e}", file=sys.stderr)
            return 2
    diff = compare.compare(*reports)
    print(json.dumps(diff, indent=2) if a.format == "json" else compare.render(diff))
    return 0


def _load_plugins(specs: List[str]) -> bool:
    from . import plugins

    for spec in specs:
        try:
            plugins.load(spec)
        except Exception as e:  # noqa: BLE001 - any import failure is a usage error here
            print(f"vibeaudit: cannot load plugin {spec}: {type(e).__name__}: {e}", file=sys.stderr)
            return False
    return True


def cmd_test_rule(a: argparse.Namespace) -> int:
    from . import rulecheck

    if not _load_plugins(a.plugin):
        return 2
    rule = a.rule.strip().upper()
    if rule not in RULES:
        print(f"vibeaudit: unknown rule: {a.rule} (see `vibeaudit rules`; a plugin's rule needs --plugin)", file=sys.stderr)
        return 2
    if not os.path.exists(a.sample):
        print(f"vibeaudit: path not found: {a.sample}", file=sys.stderr)
        return 2
    out = rulecheck.run_rule(rule, a.sample)
    if a.format == "json":
        print(json.dumps(out, indent=2))
    else:
        print(f"{rule} {'fires' if out['fires'] else 'does not fire'} on {a.sample}")
        for f in out["findings"]:
            print(f"  {f['file']}:{f['line']}  [{f['severity']}] {f['message']}")
        for note in out["notes"]:
            print(f"  note: {note}")
    if out["errors"]:
        return 2
    return 0 if out["fires"] != a.expect_silent else 1


def cmd_validate(a: argparse.Namespace) -> int:
    from . import rulecheck

    if not os.path.isdir(a.path):
        print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
        return 2
    out = rulecheck.validate(Path(a.path), a.config, a.plugin, a.policy)
    if a.format == "json":
        print(json.dumps(out, indent=2))
    else:
        for kind in ("checked", "errors", "warnings"):
            for line in out[kind]:
                print(f"{kind.rstrip('s'):<8} {line}")
        print("valid" if out["ok"] else f"not valid: {len(out['errors'])} errors")
    return 0 if out["ok"] else 1


def cmd_policy(a: argparse.Namespace) -> int:
    from . import policy
    from .config import project_options
    from .report import render_json
    from .scanner import scan

    if not _load_plugins(a.plugin):
        return 2
    target = Path(a.target)
    try:
        rules = policy.load(Path(a.policy) if a.policy else (target if target.is_dir() else Path(".")) / policy.FILE)
        if target.is_dir():
            over = {"min_severity": "info", **({"offline": True} if a.offline else {})}
            report = loads_json(render_json(scan(str(target), project_options(str(target), a.config, **over))))
        else:
            report = loads_json(read_bounded_bytes(target, 50 * 1024 * 1024).decode("utf-8"))
        broken = policy.check(rules or {}, report if isinstance(report, dict) else {})
    except (ConfigError, OSError, ValueError) as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2
    if a.format == "json":
        print(json.dumps({"ok": not broken, "violations": broken}, indent=2))
    else:
        for b in broken:
            print(f"{b['policy']}: {b['message']}")
        print(f"policy {'passed' if not broken else f'broken: {len(broken)} violations'}")
    return 1 if broken else 0


def _resolve_scan_config(a: argparse.Namespace, cfg_dir: Path) -> Tuple[dict, Optional[str], Optional[dict], Optional[List[str]]]:
    cfg, cfg_path = ({}, None) if a.no_config else load_config(cfg_dir, a.config)
    drift = None
    base_ignore: Optional[List[str]] = None
    if a.base:
        from .config import drift as config_drift
        from .config import load_at, load_ignore_at

        if a.config:
            raise ConfigError("use --config or --base, not both")
        head_cfg = cfg if not a.no_config else load_config(cfg_dir)[0]
        base_cfg, base_path = load_at(cfg_dir, a.base)
        drift = config_drift(cfg_dir, head_cfg, base_cfg, a.base)
        if not a.no_config:  # scan with the base branch's settings: a pull request cannot loosen its own scan
            cfg, cfg_path = base_cfg, base_path
            base_ignore = load_ignore_at(cfg_dir, a.base)
    elif a.fail_on_config_drift:
        raise ConfigError("--fail-on-config-drift needs --base REV")
    return cfg, cfg_path, drift, base_ignore


def _parse_report_specs(specs: List[str]) -> Optional[List[Tuple[str, str]]]:
    reports = []
    for spec in specs:
        fmt, _, path = spec.partition(":")
        if len(fmt) == 1 and path.startswith(("\\", "/")):
            fmt, path = "", spec
        fmt = fmt.lower()
        default = f"vibeaudit-report.{EXTENSIONS.get(fmt, '')}"
        if fmt == "compliance":
            framework, _, path = path.partition(":")
            fmt, default = f"compliance:{framework.lower()}", f"vibeaudit-compliance-{framework.lower()}.html"
            if fmt not in RENDERERS:
                print(f"vibeaudit: unknown compliance framework {framework!r} (use {', '.join(compliance.FRAMEWORKS)})", file=sys.stderr)
                return None
        if fmt not in RENDERERS:
            print(f"vibeaudit: unknown report format {fmt!r} (use json, sarif, md, html, txt, docx, pdf, prompt, badge, junit, codeclimate, aibom, compliance:FRAMEWORK)", file=sys.stderr)
            return None
        reports.append((fmt, path or default))
    return reports


def _build_scan_options(
    a: argparse.Namespace, cfg: dict, prof: dict, prof_name: Any, cfg_path: Optional[str],
    cfg_dir: Path, base_ignore: Optional[List[str]], changes: Any, log: Any,
) -> Optional[Any]:
    from .scanner import Options

    def pick(flag, key, default):
        return flag if flag is not None else cfg.get(key, default)

    def pick_prof(flag, key, default):
        if flag is not None:
            return flag
        if key in cfg:
            return cfg[key]
        return prof.get(key, default)

    disabled = {x.strip() for d in list(a.disable) + list(cfg.get("disable", [])) + list(prof.get("disable", ())) for x in d.split(",") if x.strip()}
    unknown = [d for d in disabled if d not in RULES and d not in CATEGORIES and ":" not in d]
    if unknown:
        print(f"vibeaudit: unknown rule or category: {', '.join(sorted(unknown))}", file=sys.stderr)
        return None
    baseline = a.baseline
    if baseline is None and cfg.get("baseline"):
        baseline = str((cfg_dir if a.base else Path(cfg_path).parent) / str(cfg["baseline"])) if cfg_path else str(cfg["baseline"])
    scan_timeout_raw = pick(a.scan_timeout, "scan_timeout", None)
    scan_timeout: Optional[float] = None
    if scan_timeout_raw is not None:
        scan_timeout = _parse_positive_float(scan_timeout_raw, "--scan-timeout")
        if scan_timeout is None:
            return None
    file_timeout = _parse_positive_float(pick(a.file_timeout, "file_timeout", 30.0), "--file-timeout")
    if file_timeout is None:
        return None
    jobs_raw = pick(a.jobs, "jobs", 0)
    if isinstance(jobs_raw, bool) or not isinstance(jobs_raw, int) or jobs_raw < 0:
        print("vibeaudit: --jobs must be a non-negative integer", file=sys.stderr)
        return None
    cfg_disabled = sorted({x.strip() for d in cfg.get("disable", []) for x in str(d).split(",") if x.strip()}) if cfg_path else []
    if a.verify_secrets:
        from .secretverify import WARNING

        print(f"vibeaudit: warning: {WARNING}", file=sys.stderr)
    return Options(
        offline=bool(pick(a.offline, "offline", False)), excludes=list(a.exclude) + list(cfg.get("exclude", [])),
        disabled=disabled, min_severity=pick_prof(a.min_severity, "min_severity", "low"),
        external=pick(a.external, "external", "auto"), baseline=baseline,
        max_file_bytes=pick(a.max_file_size, "max_file_size", 1_000_000), llm=pick(a.llm, "llm", None),
        llm_model=pick(a.llm_model, "llm_model", None), llm_review=a.llm_review,
        llm_max_requests=max(0, pick(a.llm_max_requests, "llm_max_requests", 10)),
        file_timeout=max(0.1, file_timeout), scan_timeout=scan_timeout,
        auth_helpers=list(cfg.get("auth_helpers", [])), sanitizers=list(cfg.get("sanitizers", [])),
        public_paths=list(cfg.get("public_paths", [])), changes=changes, log=log,
        feedback=not a.no_config and not a.no_feedback and not bool(a.base),
        cache=not a.no_cache, include_preview=bool(pick_prof(a.include_preview, "include_preview", False)),
        gate_severe_preview=False if a.no_gate_severe_preview else bool(cfg.get("gate_severe_preview", True)),
        history=bool(a.history), history_commits=max(1, int(a.history_commits)),
        verify_secrets=bool(a.verify_secrets), risk_signals=bool(a.risk_signals),
        no_config=bool(a.no_config), ignore_lines=base_ignore,
        score_model=str(pick(a.score_model, "score_model", "diminishing-v2")),
        jobs=jobs_raw, profile=prof_name, config_path=cfg_path, config_disabled=cfg_disabled,
        require_ignore_reason=bool(pick(a.require_ignore_reason, "require_ignore_reason", False)),
    )


def _record_drift_and_privacy(
    a: argparse.Namespace, opts: Any, res: Result, cfg_dir: Path, target: Path,
    is_single_file: bool, drift: Optional[dict],
) -> Optional[int]:
    if drift is not None:
        res.meta["config_drift"] = dict(drift, base=a.base)
        n_set, n_sup = len(drift["settings"]), len(drift["suppressions"])
        res.meta.setdefault("notes", []).append(
            f"Config drift since {a.base}: {n_set} weakening setting change(s), {n_sup} new inline suppression(s)"
            + (" (this scan used the settings from " + a.base + ")" if not a.no_config else "") + ".")
        for d in drift["settings"]:
            what = f"adds {d['added']!r}" if "added" in d else f"changes {d['from']!r} -> {d['to']!r}"
            print(f"vibeaudit: config drift: {d['setting']} {what}", file=sys.stderr)
        for d in drift["suppressions"]:
            print(f"vibeaudit: config drift: new suppression at {d['file']}:{d['line']}: {d['text']}", file=sys.stderr)
    if getattr(a, "privacy_report", False):
        from . import llm
        from .files import Project
        from .scanner import _risky_files

        proj = Project(cfg_dir.resolve(), opts.excludes, opts.max_file_bytes,
                       single_file=target.resolve() if is_single_file else None, ignore_file=not opts.no_config)
        pr = llm.privacy_report(proj, res.findings, _risky_files(proj, res.findings, res.routes),
                                opts.llm_max_requests, include_review=bool(a.llm_review))
        lines = [
            f"vibeaudit privacy-report: {len(pr['triage'])} finding snippets + {len(pr['review'])} full files "
            f"({pr['total_bytes']} bytes, {pr['redactions']} redacted secrets; nothing sent)"
        ] + [
            f"  triage {item['rule']} {item['file']}:{item['lines']} ({item['bytes']} bytes)" for item in pr["triage"]
        ] + [
            f"  review {item['file']}:{item['lines']} ({item['bytes']} bytes)" for item in pr["review"]
        ]
        sys.stdout.write("\n".join(lines) + "\n")
        return 0
    return None


def _compute_scan_exit(
    a: argparse.Namespace, res: Result, fail_on: str, regression: Any,
    drift: Optional[dict], fail_on_partial: bool, allow_empty: bool, log: Any,
) -> int:
    if fail_on != "none" and any(at_least(f.severity, fail_on) for f in res.gating):
        log(f"exit code 1: findings at or above {fail_on} (choose the level with --fail-on, or none to always exit 0)")
        return 1
    if regression is not None and res.meta["baseline_score"] - res.meta["score_whole_project"] > a.fail_on_regression:
        return 1
    if a.fail_on_config_drift and drift and (drift["settings"] or drift["suppressions"]):
        print(f"vibeaudit: failing because the config or inline suppressions changed since {a.base} "
              "(--fail-on-config-drift); a reviewer should approve each one", file=sys.stderr)
        return 1
    if fail_on_partial and res.meta.get("coverage", {}).get("overall_status") == "partial":
        reasons = res.meta["coverage"].get("incomplete_reasons") or ["incomplete scan coverage"]
        print(f"vibeaudit: failing because coverage is partial (--fail-on-partial): {'; '.join(reasons)}", file=sys.stderr)
        return 1
    if res.meta.get("files_scanned", 0) == 0 and not allow_empty:
        print("vibeaudit: failing because 0 files were scanned (check path/--exclude, or pass --allow-empty)", file=sys.stderr)
        return 1
    return 0


def cmd_scan(a: argparse.Namespace) -> int:
    from .config import PROFILES
    from .scanner import scan

    target = Path(a.path)
    if not target.exists():
        print(f"vibeaudit: path not found: {a.path} (give the folder or file to scan, for example `vibeaudit scan .`)", file=sys.stderr)
        return 2
    is_single_file = target.is_file()
    if not target.is_dir() and not is_single_file:
        print(f"vibeaudit: not a file or directory: {a.path}", file=sys.stderr)
        return 2
    if is_single_file and a.monorepo:
        print("vibeaudit: --monorepo requires a directory", file=sys.stderr)
        return 2
    cfg_dir = target.resolve().parent if is_single_file else target
    try:
        cfg, cfg_path, drift, base_ignore = _resolve_scan_config(a, cfg_dir)
    except ConfigError as e:
        print(f"vibeaudit: {e}", file=sys.stderr)
        return 2

    pick = lambda flag, key, default: flag if flag is not None else cfg.get(key, default)  # noqa: E731
    if (a.update_feed or os.environ.get("VIBEAUDIT_AUTO_UPDATE", "") in ("1", "true", "yes")) and not pick(a.offline, "offline", False):
        from . import updater

        updater.refresh_feed_for_scan(lambda msg: print(f"vibeaudit: {msg}", file=sys.stderr))

    prof_name = pick(a.profile, "profile", None)
    prof = PROFILES.get(str(prof_name), {}) if prof_name else {}
    pick_prof = lambda flag, key, default: flag if flag is not None else (cfg[key] if key in cfg else prof.get(key, default))  # noqa: E731
    fail_on = str(pick_prof(a.fail_on, "fail_on", "high"))
    if not _load_plugins(a.plugin):
        return 2
    changes = None
    if a.staged or a.diff:
        if a.staged and a.diff:
            print("vibeaudit: use either --staged or --diff, not both", file=sys.stderr)
            return 2
        from .gitdiff import DiffError, changed

        try:
            changes = changed(cfg_dir, staged=a.staged, base=a.diff)
        except DiffError as e:
            print(f"vibeaudit: cannot compute changes: {e}", file=sys.stderr)
            return 2
    reports = _parse_report_specs(a.report)
    if reports is None:
        return 2
    to_stdout = any(p == "-" for _f, p in reports)
    log = lambda msg: (None if a.quiet else print(f"vibeaudit: {msg}", file=sys.stderr))  # noqa: E731
    opts = _build_scan_options(a, cfg, prof, prof_name, cfg_path, cfg_dir, base_ignore, changes, log)
    if opts is None:
        return 2
    if cfg_path:
        log(f"using settings from {cfg_path}")
    if opts.config_disabled:
        print(f"vibeaudit: warning: project config {cfg_path} disables {', '.join(opts.config_disabled)} "
              "(use --no-config to audit untrusted code)", file=sys.stderr)
    regression = None
    if a.fail_on_regression is not None:
        from .scanner import read_baseline

        got = read_baseline(opts.baseline) if opts.baseline else None
        if a.fail_on_regression < 0 or got is None or got[1] is None:
            print("vibeaudit: --fail-on-regression needs N >= 0 and a --baseline JSON report with a score "
                  "(write one with --write-baseline or --report json)", file=sys.stderr)
            return 2
        regression = (got[0], got[1], opts.changes)
        opts.baseline, opts.changes = None, None
    if getattr(a, "privacy_report", False):
        opts.llm = None
    try:
        if not is_single_file and pick(a.monorepo, "monorepo", False):
            from . import monorepo

            res: Result = monorepo.scan(a.path, opts)
        else:
            res = scan(a.path, opts)
    except KeyboardInterrupt:
        return 130
    if (early := _record_drift_and_privacy(a, opts, res, cfg_dir, target, is_single_file, drift)) is not None:
        return early
    if regression is not None:
        from .gitdiff import keep

        known, base_score, only = regression
        full_score = res.score
        if full_score is None:
            print("vibeaudit: --fail-on-regression cannot compare an empty scan (0 files scanned)", file=sys.stderr)
            return 1
        res.findings = [f for f in res.findings if f.fingerprint not in known and (only is None or keep(only, f.file, f.line))]
        res.meta["score_whole_project"], res.meta["baseline_score"] = full_score, base_score
        res.meta["score_delta"] = full_score - base_score
        if only is not None:
            res.meta["changed_files"] = len(only)
        drop = base_score - full_score
        print(f"vibeaudit: whole-project score {full_score}, baseline {base_score} "
              f"({'down ' + str(drop) if drop > 0 else 'no drop'}; allowed {a.fail_on_regression})", file=sys.stderr)
    try:
        if a.write_baseline:
            write_report(res, "json", a.write_baseline)
            print(f"vibeaudit: baseline with {len(res.findings)} findings written to {a.write_baseline}", file=sys.stderr)
            return 0
        for fmt, path in reports:
            write_report(res, fmt, path)
    except OSError as e:
        print(f"vibeaudit: cannot write the report: {e}", file=sys.stderr)
        return 2
    color = not a.no_color and not os.environ.get("NO_COLOR") and (sys.stderr if to_stdout else sys.stdout).isatty()
    (sys.stderr if to_stdout else sys.stdout).write(render_text(res, color, verbose=not a.quiet, cli_path=a.path))
    for fmt, path in reports:
        if path != "-":
            print(f"vibeaudit: wrote {fmt} report to {path}", file=sys.stderr)
    return _compute_scan_exit(
        a, res, fail_on, regression, drift,
        bool(pick_prof(a.fail_on_partial, "fail_on_partial", False)),
        bool(pick(a.allow_empty, "allow_empty", False)), log,
    )


def main(argv: Optional[List[str]] = None) -> int:
    _reconfigure_streams()
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["attest"] and len(argv) > 1 and argv[1] not in ("create", "verify", "-h", "--help"):
        argv.insert(1, "create")  # `vibeaudit attest report.json` means create
    if argv[:1] == ["sbom"] and argv[1:2] not in (["create"], ["diff"], ["-h"], ["--help"]):
        argv.insert(1, "create")  # `vibeaudit sbom .` means create
    a, extra = parser.parse_known_args(argv)
    if extra:  # argparse would show the top-level usage, which lists none of the command's options
        parser.error(f"unrecognized arguments: {' '.join(extra)} (see `vibeaudit {a.command} --help`)")
    if a.command == "attest":
        return cmd_attest(a)
    if a.command in ("sbom", "cbom"):
        from . import cbom, sbom

        try:
            return (sbom if a.command == "sbom" else cbom).cli(a)
        except (ConfigError, OSError) as e:
            print(f"vibeaudit: {a.command}: {e}", file=sys.stderr)
            return 2
    if a.command == "rules":
        return cmd_rules("json" if getattr(a, "json", False) else a.format)
    if a.command == "claims":
        return cmd_claims(a)
    if a.command == "explain":
        return cmd_explain(a)
    if a.command == "probe":
        return cmd_probe(a)
    if a.command == "verify":
        return cmd_verify(a)
    if a.command == "test-exploit":
        return cmd_test_exploit(a)
    if a.command == "regress":
        return cmd_regress(a)
    if a.command == "studio":
        from . import studio
        from .config import project_options

        if not os.path.isdir(a.path):
            print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
            return 2
        if not 0 <= a.port <= 65535:
            print("vibeaudit: --port must be between 0 and 65535", file=sys.stderr)
            return 2
        try:
            opts = project_options(a.path, a.config, offline=True, external="none")
        except ConfigError as e:
            print(f"vibeaudit: {e}", file=sys.stderr)
            return 2
        return studio.main(a.path, opts, a.port, not a.no_browser,
                           lambda: project_options(a.path, a.config, offline=True, external="none"))
    if a.command == "routes":
        return cmd_routes(a)
    if a.command == "map":
        return cmd_map(a)
    if a.command == "agents":
        return cmd_agents(a)
    if a.command == "mcp-pin":
        from . import mcppin

        if a.check:
            return mcppin.cli_diff(a.output, "text", a.timeout, a.allow_exec)
        return mcppin.cli_pin(a.target, a.config, a.output, a.timeout, a.inherit_env, a.env, a.container, a.allow_exec)
    if a.command == "mcp-diff":
        from . import mcppin

        return mcppin.cli_diff(a.lockfile, a.format, a.timeout, a.allow_exec)
    if a.command == "mcp-test":
        from . import mcptest

        return mcptest.cli(a)
    if a.command == "lsp":
        from .lsp import main as lsp_main

        return lsp_main()
    if a.command == "mcp":
        from .mcp_server import main as mcp_main

        for r in a.root:
            if not os.path.isdir(r):
                print(f"vibeaudit: --root is not a directory: {r}", file=sys.stderr)
                return 2
        return mcp_main(roots=a.root or None, untrusted=a.untrusted, allow_client_roots=a.allow_client_roots)
    if a.command == "scan":
        return cmd_scan(a)
    if a.command == "impact":
        return cmd_impact(a)
    if a.command == "fix":
        return cmd_fix(a)
    if a.command == "compare":
        return cmd_compare(a)
    if a.command == "test-rule":
        return cmd_test_rule(a)
    if a.command == "validate":
        return cmd_validate(a)
    if a.command == "policy":
        return cmd_policy(a)
    if a.command == "review":
        from . import review
        from .config import drift as config_drift
        from .config import load_at, load_ignore_at, project_options

        if not os.path.isdir(a.path):
            print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
            return 2
        try:
            root_p = Path(a.path)
            drift_info = None
            if a.base:
                if a.config:
                    raise ConfigError("use --config or --base, not both")
                head_cfg = load_config(root_p)[0]
                base_cfg, base_path = load_at(root_p, a.base)
                drift_info = dict(config_drift(root_p, head_cfg, base_cfg, a.base), base=a.base)
                opts = project_options(a.path, offline=True, external="none", feedback=False,
                                       ignore_lines=load_ignore_at(root_p, a.base))
                if base_path is None:
                    opts.no_config = True
                    opts.excludes = []
                    opts.disabled = set()
                    opts.auth_helpers = []
                    opts.sanitizers = []
                    opts.public_paths = []
                else:
                    opts.excludes = list(base_cfg.get("exclude", []))
                    opts.disabled = {x.strip() for d in base_cfg.get("disable", []) for x in str(d).split(",") if x.strip()}
                    opts.auth_helpers = list(base_cfg.get("auth_helpers", []))
                    opts.sanitizers = list(base_cfg.get("sanitizers", []))
                    opts.public_paths = list(base_cfg.get("public_paths", []))
            else:
                if a.fail_on_config_drift:
                    raise ConfigError("--fail-on-config-drift needs --base REV")
                opts = project_options(a.path, a.config, offline=True, external="none")
        except ConfigError as e:
            print(f"vibeaudit: {e}", file=sys.stderr)
            return 2
        opts.excludes += a.exclude
        rc = review.run(a.path, a.diff, opts, a.post, max(0, a.max_comments), print,
                        lambda m: print(f"vibeaudit: {m}", file=sys.stderr), drift=drift_info)
        if rc != 0:
            return rc
        if a.fail_on_config_drift and drift_info and (drift_info.get("settings") or drift_info.get("suppressions")):
            print(f"vibeaudit: failing because the config or inline suppressions changed since {a.base} "
                  "(--fail-on-config-drift); a reviewer should approve each one", file=sys.stderr)
            return 1
        return 0
    if a.command == "watch":
        from . import watch

        if not os.path.isdir(a.path):
            print(f"vibeaudit: not a directory: {a.path}", file=sys.stderr)
            return 2
        try:
            opts = watch.main_options(a.path, a.config, a.exclude, a.min_severity)
        except ConfigError as e:
            print(f"vibeaudit: {e}", file=sys.stderr)
            return 2
        return watch.run(a.path, opts, sys.stdout, max(0.1, a.interval),
                         options=lambda: watch.main_options(a.path, a.config, a.exclude, a.min_severity))
    if a.command == "update":
        return cmd_update(a)
    if a.command == "doctor":
        return cmd_doctor(a)
    if a.command == "init":
        return cmd_init(a)
    if a.command == "feedback":
        return cmd_feedback(a)
    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
