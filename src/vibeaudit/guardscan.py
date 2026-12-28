"""Guards that look right but let the attack through, in Python, JS/TS, PHP and Go.

- BE006: a path is confined by comparing its resolved form to the base directory as a string prefix, without a
  trailing separator, so `/srv/app-evil` passes a check against `/srv/app` (partial path traversal).
- BE005: a URL allowlist regex ends right after the host name, so `https://allowed.example.attacker.net` passes a
  check meant for `https://allowed.example`.
- AUTH016: a record's tenant id is compared with the current user's tenant id, with no null check, so a user who
  belongs to no tenant (None) passes for every record that has none either.
"""
from __future__ import annotations

import re
from typing import Callable, Optional

from .files import Project, SourceFile
from .guard import GUARD, finditer
from .model import Finding

Emit = Callable[[Finding], None]

_COMMENT = {
    "py": re.compile(r"""'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|(#[^\n]*)"""),
    "c": re.compile(r"""'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`|(//[^\n]*|/\*[\s\S]*?\*/)"""),
    "php": re.compile(r"""'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|((?://|#)[^\n]*|/\*[\s\S]*?\*/)"""),
}

# a call that turns a path into its absolute, normalised form
RESOLVER = {
    "py": r"(?:os\.path\.(?:realpath|abspath|normpath)\s*\(|\.resolve\s*\(|\.absolute\s*\()",
    "js": r"(?:path\.(?:resolve|normalize)\s*\(|realpathSync\s*\(|realpath\s*\()",
    "php": r"\brealpath\s*\(",
    "go": r"\bfilepath\.(?:Abs|Clean|EvalSymlinks)\s*\(",
}
_ARG = r"([^,()]*(?:\([^()]*\)[^,()]*)*)"
PREFIX = {
    "py": re.compile(r"(?<![\w.])((?:(?:str|os\.fspath)\s*\(\s*)?[A-Za-z_][\w.]{0,80}(?:\s*\))?)\s*\.startswith\s*\(" + _ARG + r"\)"),
    "js": re.compile(r"(?<![\w.])([A-Za-z_$][\w.$]{0,80})\s*\.startsWith\s*\(" + _ARG + r"\)"),
    "php": re.compile(r"\bstr_starts_with\s*\(\s*" + _ARG + r",\s*" + _ARG + r"\)"
                      r"|\bstrpos\s*\(\s*" + _ARG + r",\s*" + _ARG + r"\)\s*[!=]==?\s*0\b"
                      r"|\bsubstr\s*\(\s*" + _ARG + r",\s*0\s*,\s*(?:strlen|mb_strlen)\s*\(\s*" + _ARG + r"\)\s*\)"),
    "go": re.compile(r"\bstrings\.HasPrefix\s*\(\s*" + _ARG + r",\s*" + _ARG + r"\)"),
}
JS_BARE_TMPL = re.compile(r"^\s*`\$\{\s*([A-Za-z_$][\w$.]{0,80})\s*\}`\s*$")
# the base already ends in a separator, or the check is not about a base directory at all
SEPARATOR = re.compile(r"""os\.sep|os\.path\.sep|path\.sep|DIRECTORY_SEPARATOR|PathSeparator|['"`][\\/]+['"`]|\+|\.\s*['"]/""")
LITERAL = re.compile(r"""^\s*(?:[rbuf]?['"`]|\(|\[)""")


def _strip(text: str, rx: re.Pattern) -> str:
    return rx.sub(lambda m: re.sub(r"[^\n]", " ", m.group(1)) if m.group(1) else m.group(0), text)


def _name(expr: str) -> str:
    """The variable an argument expression is about: `str(base)` -> base, `$this->root` -> root."""
    found = re.findall(r"[A-Za-z_$][\w$]*", re.sub(r"\b(?:str|String|realpath|filepath\.\w+|path\.\w+)\s*\(", "", expr))
    return found[-1].lstrip("$") if found else ""


class GuardScanner:
    def __init__(self, project: Project, emit: Emit):
        self.p = project
        self.emit = emit
        self.seen: set = set()

    def add(self, sf: SourceFile, rule: str, off: int, msg: str) -> None:
        line = sf.line_at(off)
        if (rule, sf.rel, line) in self.seen:
            return
        self.seen.add((rule, sf.rel, line))
        self.emit(Finding(rule, sf.rel, line, msg, "high", sf.line(line).strip()[:200]))

    def run(self) -> None:
        for sf in self.p.files:
            if sf.text is None or sf.is_test or sf.is_example or sf.is_vendored:
                continue
            lang = _lang(sf)
            if lang:
                GUARD.run(sf.rel, "prefix guards", self._file, sf, lang)

    def _file(self, sf: SourceFile, lang: str) -> None:
        text = sf.text or ""
        code = _strip(text, _COMMENT["py" if lang == "py" else "php" if lang == "php" else "c"])
        self._prefix(sf, lang, code)
        if lang != "go":
            self._tenant_eq(sf, code)
        if "http" in code:
            self._url_regex(sf, code)
        if lang == "py" and ("getaddrinfo" in code or "gethostbyname" in code):
            self._dns_rebinding_ssrf(sf, code)

    def _dns_rebinding_ssrf(self, sf: SourceFile, code: str) -> None:
        """BE005: DNS resolution + IP private-range check followed by unpinned HTTP fetch or redirects enabled."""
        import ast

        from .files import py_tree

        try:
            tree = py_tree(sf)
        except (SyntaxError, ValueError):
            return
        http_re = re.compile(r"\b(?:requests|httpx|aiohttp|urllib)\.(?:get|post|put|patch|delete|request|urlopen|Client|AsyncClient)\s*\(")
        dns_re = re.compile(r"\b(?:getaddrinfo|gethostbyname)\s*\(")
        ip_re = re.compile(r"\b(?:is_private|is_loopback|is_link_local|is_global|ip_address)\b")
        pin_re = re.compile(r"(?i)HTTPAdapter|connect_to|pinned_ip|resolve_hook|custom_transport|BaseTransport|AsyncBaseTransport")
        no_redir_re = re.compile(r"(?i)(?:allow_redirects|follow_redirects)\s*=\s*False")
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            src = "\n".join(sf.lines[fn.lineno - 1: getattr(fn, "end_lineno", fn.lineno) or fn.lineno])
            if not (dns_re.search(src) and ip_re.search(src) and http_re.search(src)):
                continue
            if pin_re.search(src) and no_redir_re.search(src):
                continue
            m = http_re.search(src)
            off = len("\n".join(sf.lines[: fn.lineno - 1])) + (1 if fn.lineno > 1 else 0) + (m.start() if m else 0)
            self.add(sf, "BE005", off,
                     "SSRF guard resolves DNS and checks IP ranges before an outbound HTTP request without pinning "
                     "the resolved IP and disabling redirects (DNS rebinding / redirect TOCTOU).")

    def _prefix(self, sf: SourceFile, lang: str, code: str) -> None:
        resolver = re.compile(RESOLVER[lang])
        if not resolver.search(code):
            return
        for m in finditer(PREFIX[lang], code):
            args = [g for g in m.groups() if g is not None]
            subject, base = args[0], args[1]
            if lang == "js":
                tm = JS_BARE_TMPL.match(base)
                if tm:
                    base = tm.group(1)
            if LITERAL.match(base) or SEPARATOR.search(base) or not _name(base) or not _name(subject):
                continue
            window = code[max(0, m.start() - 1500):m.start()]
            names = {_name(subject), _name(base)}
            # one side must be a path resolved in the lines before the check (or resolved in place)
            resolved = any(resolver.search(a) for a in (subject, base)) or any(
                re.search(r"(?:\$|\b)" + re.escape(n) + r"(?:\s*,\s*\w+)*\s*:?=\s*[^\n;]*" + RESOLVER[lang], window) for n in names if n)
            if not resolved:
                continue
            # the base was given its trailing separator where it was last built
            built = re.findall(r"(?:\$|\b)" + re.escape(_name(base)) + r"\s*(?:\.|\+)?:?=(?!=)([^\n;]*)", window)
            if built and SEPARATOR.search(built[-1]):
                continue
            self.add(sf, "BE006", m.start(),
                     "The path is confined by a string prefix check without a trailing separator: a sibling directory "
                     "whose name starts with the base (base + '-evil') passes. Compare against base + separator, or "
                     "use a relative-path check (relative_to, commonpath, filepath.Rel).")

    def _tenant_eq(self, sf: SourceFile, code: str) -> None:
        for m in finditer(TENANT_EQ, code):
            if not any(USERISH.search(side) for side in m.groups()):
                continue
            # a null check on either id in the lines around the comparison
            if NULLISH.search(code[max(0, m.start() - 400):m.end() + 200]):
                continue
            self.add(sf, "AUTH016", m.start(),
                     "The tenant check compares two ids that can both be empty: a user with no tenant matches every "
                     "record without one. Reject a missing tenant id before comparing.")

    def _url_regex(self, sf: SourceFile, code: str) -> None:
        for m in finditer(URL_ALLOW, code):
            if HOST_END.match(code, m.end()):
                self.add(sf, "BE005", m.start(),
                         "The URL allowlist regex ends right after the host name, so a host that only starts with the "
                         "allowed name (allowed.example.attacker.net) passes. End the host with (?:[:/?#]|$).")


# `^https?://host` with an escaped dot in the host, written as a regex (JS literal or a string)
_BS = r"\\{1,2}"
_ATOM = r"(?:\((?:\?:)?[\w\\.\-|]*\)[?*]?|[\w\-]|" + _BS + r"\.)"
URL_ALLOW = re.compile(r"\^https\??:(?:\\{0,2}/){2}" + _ATOM + "*?" + _BS + r"\." + _ATOM + "*")
# what makes the match unsafe: the regex ends there (closing / of a literal, or the string's quote)
HOST_END = re.compile(r"""/[gimsuy]*\s*(?:[.,;)\]}]|$)|['"`]\s*(?:[,)]|$)""", re.M)


_TID = r"(?:gym|org|organi[sz]ation|tenant|workspace|team|company)_?[iI]d"
TENANT_EQ = re.compile(r"(?i)([\w.$>\-\[\]'\"()]{0,80}?\b" + _TID + r")\b\s*!==?\s*([\w.$>\-\[\]'\"()]{0,80}?\b" + _TID + r")\b")
USERISH = re.compile(r"(?i)\brequest\.user\b|current_?user|\$user\b|auth\(\)->user|\bsession\b|\breq\.user\b")
NULLISH = re.compile(r"\bNone\b|\bnull\b|\bundefined\b|\bis_null\b|\bempty\s*\(")


def _lang(sf: SourceFile) -> Optional[str]:
    low = sf.rel.lower()
    if sf.kind in ("py", "js", "go"):
        return sf.kind
    return "php" if low.endswith(".php") else None
