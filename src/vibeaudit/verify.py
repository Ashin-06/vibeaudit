"""`vibeaudit verify`: check static findings against a running app you own, one targeted probe per finding.

Each finding gets one result (docs/VERIFY_COVERAGE.md lists which rules have a probe and what each probe sends):
- dynamically_confirmed: a probe reproduced it; the redacted requests and responses are kept, with a curl line each.
- dynamically_refuted: the probe ran and the app defended itself. This holds only for the conditions tested, which the
  result lists (`conditions`), e.g. "anonymous GET /admin" or "SSRF private address"; untested conditions are named.
- inconclusive: the probe could not decide; `missing` names the exact prerequisite (test users, --allow-writes, a
  route, a local target, a decisive answer).
- not_tested: no runtime probe exists for the rule. (`static` on a finding means no verify run looked at it.)
A finding is never marked confirmed without a recorded probe.

Safety boundaries (docs/USAGE.md "vibeaudit verify"):
- Requests go to the target's host only, never to any other host. The target must be localhost / 127.0.0.1 / ::1,
  unless --allow-host names the target's own host, for a staging app you own.
- GET, HEAD and OPTIONS only; POST, PUT, PATCH and DELETE need --allow-writes. Redirects are never followed.
- Test users are synthetic accounts you create for the test (env or a JSON file), never real people's credentials.
- SSRF and path traversal aim at canaries only: a local canary server and a canary file vibeaudit writes, both on this
  machine, so they are tested only when the target is local.
- Rate limits are tested with one bounded burst (--burst, 30 at most) and as many paced, sustained requests.
  Evidence is redacted before it is stored."""
from __future__ import annotations

import json
import math
import os
import re
import secrets
import shlex
import tempfile
import time
import urllib.parse
from difflib import SequenceMatcher
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .attackgraph import route_of
from .exploit import ExploitError, validate_localhost
from .llm import redact
from .model import Finding, Route
from .probe import (CORS_CANARY_ORIGIN, FILEISH, LOGOUT_PATH, PARAM_SEG, REDIRECT_CANARY, REDIRECTISH, URLISH,
                    Canary, Target, _origin_allows_canary, _redirects_to_canary, concrete, param_names, signed_out)
from .store import loads_json, read_bounded_bytes

STATIC, NOT_TESTED, CONFIRMED, REFUTED, INCONCLUSIVE = (
    "static", "not_tested", "dynamically_confirmed", "dynamically_refuted", "inconclusive")
READ_ONLY = ("GET", "HEAD", "OPTIONS")
WRITES = ("POST", "PUT", "PATCH", "DELETE")
CHECKS = {
    "AUTH001": "auth", "AUTH008": "auth", "AUTH017": "auth", "AUTH018": "auth", "AUTH029": "auth",
    "CTL005": "auth", "TRUST001": "auth", "VOICE003": "auth", "VOICE007": "auth",
    "JAVA001": "auth", "JAVA003": "auth", "CSHARP001": "auth",
    "MCP003": "auth", "MCP007": "auth",
    "AUTH002": "role", "AUTH032": "role",
    "AUTH003": "idor", "AUTH016": "idor", "AUTH027": "idor", "AUTH028": "idor", "AUTH030": "idor", "AUTH031": "idor",
    "MCP004": "idor", "VOICE006": "idor",
    "BE006": "traversal", "BE005": "ssrf", "MCP005": "ssrf",
    "BE008": "redirect", "BE012": "cors", "AUTH010": "rate", "LLM004": "rate", "REL007": "rate",
}
# What each probe sends, and the conditions (contexts or cases) it tests: the rows of docs/VERIFY_COVERAGE.md.
PROBES = {
    "auth": ("the route without credentials; a signed-in answer to compare with",
             ["anonymous", "regular user (baseline)", "admin (baseline)"]),
    "role": ("the admin route as each context; refuted only when a regular user is refused and an admin is accepted",
             ["anonymous", "regular user", "admin"]),
    "idor": ("record ids 1-3 read by their owner, then by a non-owner in the same tenant and a user of another tenant",
             ["owner", "non-owner", "other tenant"]),
    "traversal": ("a canary file vibeaudit writes on this machine, by absolute and ../ path (local targets only)",
                  ["absolute path", "relative ../ path"]),
    "ssrf": ("URLs of a local canary server only: a loopback address, a local host name, and a canary redirect "
             "(local targets only)", ["private address", "private host name", "redirect"]),
    "redirect": ("a redirect parameter pointing at vibeaudit-canary.invalid, which never resolves", ["foreign URL"]),
    "cors": ("a request (or preflight) with a foreign Origin", ["foreign origin"]),
    "rate": ("failing requests in one burst, then paced sustained requests; a 429 or rate-limit header refutes",
             ["burst", "sustained"]),
}
SECRET_HEADER = re.compile(r"(?i)auth|cookie|token|key|secret|session|csrf")
KEEP_RESPONSE = re.compile(r"(?i)^(?:content-type|location|access-control-.*|retry-after|x?-?ratelimit.*|www-authenticate)$")
EVIDENCE_BODY = 300
MAX_EVIDENCE = 12
MAX_BURST = 30
LOGIN_PAGE = re.compile(r"(?i)<form[^>]{0,200}(?:login|sign.?in)|type=.?password")
REDIRECT_DEFAULTS = ["next", "redirect", "url", "return_to"]
USER_KEYS = {"user1": "VIBEAUDIT_USER1", "user2": "VIBEAUDIT_USER2", "other_tenant": "VIBEAUDIT_OTHER_TENANT",
             "admin": "VIBEAUDIT_ADMIN"}


class Skip(Exception):
    """The probe cannot decide; `missing` is the exact prerequisite that would let it (the finding is inconclusive)."""

    def __init__(self, missing: str, seen: str = ""):
        super().__init__(seen or missing)
        self.missing = missing


def _has_ctl(s: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in s)


def _check_header(k: str, v: str, source: str) -> Tuple[str, str]:
    name, val = k.strip(), v.strip()
    if not name or _has_ctl(name) or any(ch.isspace() for ch in name) or ":" in name:
        raise ExploitError(f"{source} contains an invalid header name {k!r}")
    if _has_ctl(val):
        raise ExploitError(f"{source} contains control characters in header {name!r}")
    return name, val


def _single_line_ascii(text: object, limit: int = 120) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text))
    cleaned = cleaned.encode("ascii", "replace").decode("ascii")
    return re.sub(r" +", " ", cleaned).strip()[:limit]


def load_users(path: Optional[str] = None) -> Dict[str, Dict[str, str]]:
    """Headers for the synthetic test users: user1 (owner), user2 (another user in the same tenant), other_tenant and
    admin. A JSON file {"user1": {"Header": "value"}, ...}, else VIBEAUDIT_USER1 / VIBEAUDIT_USER2 /
    VIBEAUDIT_OTHER_TENANT / VIBEAUDIT_ADMIN, one 'Header: value' per line. Missing users are empty."""
    if path:
        try:
            data = loads_json(read_bounded_bytes(Path(path), 1 * 1024 * 1024).decode("utf-8"))
        except (OSError, ValueError) as e:
            raise ExploitError(f"cannot read the users file {path}: {e}") from None
        users = {k: (data.get(k) or {}) if isinstance(data, dict) else {} for k in USER_KEYS}
        if not all(isinstance(u, dict) and all(isinstance(v, str) for v in u.values()) for u in users.values()):
            raise ExploitError('the users file must look like {"user1": {"Header": "value"}, "user2": {...}, '
                               '"other_tenant": {...}, "admin": {...}}')
        out_file: Dict[str, Dict[str, str]] = {}
        for user_key, hdrs in users.items():
            out_file[user_key] = dict(_check_header(str(k), v, f"users file {user_key}") for k, v in hdrs.items())
        return out_file
    out: Dict[str, Dict[str, str]] = {}
    for key, name in USER_KEYS.items():
        hdrs_env: Dict[str, str] = {}
        for line in os.environ.get(name, "").splitlines():
            if line.strip():
                if ":" not in line:
                    raise ExploitError(f"{name} takes 'Header: value' lines, e.g. 'Authorization: Bearer test-user-1'")
                k, v = line.split(":", 1)
                hk, hv = _check_header(k, v, name)
                hdrs_env[hk] = hv
        out[key] = hdrs_env
    return out


def make_target(url: str, allow_host: str = "", allow_writes: bool = False, rate: float = 5.0,
                max_requests: int = 400) -> Target:
    """A Target for local hosts, or for the one host --allow-host names; read-only methods unless --allow-writes."""
    if _has_ctl(allow_host):
        raise ExploitError("allow_host contains control characters")
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not math.isfinite(float(rate)) or float(rate) <= 0:
        raise ExploitError("rate must be a positive finite number")
    if isinstance(max_requests, bool) or not isinstance(max_requests, int) or max_requests < 1:
        raise ExploitError("max_requests must be a positive integer")
    try:
        validate_localhost(url)
        own = False
    except ExploitError as e:
        name = urllib.parse.urlsplit(url.strip()).hostname or ""
        if not allow_host or allow_host.lower() != name.lower():
            raise ExploitError(f"{e}. To test a staging app you own, pass --allow-host {name or 'HOST'}") from None
        own = True
    t = Target(url, own, float(rate), max_requests)
    t.methods = READ_ONLY + (WRITES if allow_writes else ())
    return t


def _exchange(target: Target, method: str, path: str, headers: Dict[str, str], params: Optional[Dict[str, str]],
              body: str, got: Tuple[int, Dict[str, str], str, float], secrets_seen: List[str], context: str) -> dict:
    def clean(text: str) -> str:
        for s in secrets_seen:
            if s:
                text = text.replace(s, "<REDACTED>")
        return redact(text)

    req_headers = {k: "<REDACTED>" if SECRET_HEADER.search(k) else clean(v) for k, v in headers.items()}
    url = f"{target.scheme}://{target.host}:{target.port}{target.base}{path}"
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode({k: clean(v) for k, v in params.items()})
    curl = ["curl", "-sS", "-i", "--max-redirs", "0", "-X", method, url]
    for k, v in req_headers.items():
        curl += ["-H", f"{k}: {v}"]
    if body:
        curl += ["--data-raw", clean(body[:EVIDENCE_BODY])]
    return {
        "context": context,
        "request": {"method": method, "path": path, **({"params": {k: clean(v) for k, v in params.items()}} if params else {}),
                    "headers": req_headers, **({"body": clean(body[:EVIDENCE_BODY])} if body else {})},
        "response": {"status": got[0], "headers": {k: "<REDACTED>" if SECRET_HEADER.search(k) else clean(v)
                                                   for k, v in got[1].items() if KEEP_RESPONSE.match(k)},
                     "body": clean(got[2][:EVIDENCE_BODY]), "seconds": round(got[3], 2)},
        "reproduce": " ".join(shlex.quote(c) for c in curl),
    }


_GENERIC_KEYS = frozenset({"ok", "success", "status", "message", "msg", "result", "error", "code"})
_GENERIC_TEXT = re.compile(r"^\s*(?:ok|success|done|completed|accepted|created|updated|deleted|true)\s*[.!]?\s*$", re.I)


def _is_generic_success_body(text: str) -> bool:
    """True when a response looks like generic status boilerplate rather than record-specific data."""
    raw = text.strip()
    if not raw or _GENERIC_TEXT.match(raw):
        return True
    if raw.startswith("{") and raw.endswith("}"):
        try:
            obj = loads_json(raw)
        except ValueError:
            return False
        if isinstance(obj, dict) and obj and set(k.lower() for k in obj) <= _GENERIC_KEYS:
            return all(isinstance(v, (bool, int, float, str, type(None))) for v in obj.values())
    return False


def _same(a: str, b: str, at_least: float) -> bool:
    return SequenceMatcher(None, a[:4000], b[:4000]).quick_ratio() > at_least


class Verifier:
    def __init__(self, target: Target, routes: List[Route], user1: Optional[Dict[str, str]] = None,
                 user2: Optional[Dict[str, str]] = None, burst: int = 12, *, admin: Optional[Dict[str, str]] = None,
                 other_tenant: Optional[Dict[str, str]] = None, sustained_gap: float = 1.0,
                 sustained: Optional[int] = None, owner_marker: str = "",
                 rate_headers: Tuple[str, ...] = ("ratelimit", "x-ratelimit", "retry-after")):
        self.t = target
        self.routes = routes
        self.user1, self.user2 = user1 or {}, user2 or {}
        self.admin, self.other_tenant = admin or {}, other_tenant or {}
        self.burst = max(2, min(MAX_BURST, burst))
        self.sustained = self.burst if sustained is None else max(0, min(MAX_BURST, sustained))
        self.rate_headers = tuple(h.lower() for h in rate_headers)
        self.owner_marker = owner_marker or os.environ.get("VIBEAUDIT_OWNER_MARKER", "").strip()
        gap = float(sustained_gap) if not isinstance(sustained_gap, bool) and isinstance(sustained_gap, (int, float)) and math.isfinite(float(sustained_gap)) else 1.0
        self.sustained_gap = max(0.0, min(2.0, gap))
        self.local = not target.own
        self.secrets = [v for u in (self.user1, self.user2, self.admin, self.other_tenant) for v in u.values()]
        self.log: List[dict] = []
        self.conditions: List[str] = []

    # ------------------------------------------------------------ plumbing
    def send(self, method: str, path: str, headers: Optional[Dict[str, str]] = None,
             params: Optional[Dict[str, str]] = None, body: str = "", context: str = "anonymous"
             ) -> Tuple[int, Dict[str, str], str]:
        if method not in self.t.methods:
            raise Skip(f"--allow-writes, to send the {method} request this check needs",
                       f"this check needs a {method} request; pass --allow-writes to send one")
        if not path.startswith("/") or path.startswith("//"):  # the target's host only, never an absolute URL
            raise ExploitError(f"refusing to send {path!r}: only paths on the target's host are probed")
        hdrs = dict(headers or {})
        got = self.t.request(method, path, hdrs, body, params)
        self.conditions.append(f"{context} {method} {path}")
        ex = _exchange(self.t, method, path, hdrs, params, body, got, self.secrets, context)
        if len(self.log) < MAX_EVIDENCE:
            self.log.append(ex)
        else:
            self.log[-1] = ex  # keep the latest answer as well as the first ones
        return got[0], got[1], got[2]

    def method(self, r: Route) -> str:
        for m in ("GET", "ALL") + WRITES:
            if m in r.methods:
                return "GET" if m == "ALL" else m
        return "GET"

    def run(self, findings: List[Finding]) -> Dict[str, int]:
        counts = {NOT_TESTED: 0, CONFIRMED: 0, REFUTED: 0, INCONCLUSIVE: 0}
        self.canary = Canary()
        self.canary_file = None
        try:
            self.canary_file = self._canary_file() if self.local else None
            for f in findings:
                f.verification = self.verify(f)
                counts[f.verification["status"]] += 1
                if f.verification["status"] == CONFIRMED:
                    f.confirmed = f.verification["reason"]
        finally:
            self.canary.close()
            if self.canary_file:
                Path(self.canary_file[0]).unlink(missing_ok=True)
        return counts

    def verify(self, f: Finding) -> dict:
        check = CHECKS.get(f.rule_id)
        if check is None:
            return {"status": NOT_TESTED, "reason": "no runtime probe exists for this rule"}
        route = route_of(f, self.routes)
        if route is None and check != "cors":
            return {"status": INCONCLUSIVE, "check": check, "reason": "no HTTP route was found for this finding",
                    "missing": "an HTTP route in the route model whose handler holds this finding"}
        if route is not None and LOGOUT_PATH.search(route.path):
            return {"status": INCONCLUSIVE, "check": check, "reason": "logout routes are never probed",
                    "missing": "a route other than logout (logout routes are never probed)"}
        self.log, self.conditions = [], []
        fn: Callable[[Optional[Route]], Tuple[str, str]] = getattr(self, check)
        out: dict = {}
        try:
            status, reason = fn(route)
        except Skip as e:
            status, reason, out["missing"] = INCONCLUSIVE, str(e), e.missing
        except ExploitError as e:
            status, reason, out["missing"] = INCONCLUSIVE, str(e), f"a target that answers within the limits: {e}"
        if status == CONFIRMED and not self.log:  # a confirmation always rests on a recorded probe
            status, reason, out["missing"] = INCONCLUSIVE, "no probe result was recorded", "a recorded probe result"
        tested = list(dict.fromkeys(self.conditions))
        out.update({"status": status, "check": check, "reason": reason, "conditions": tested, "evidence": self.log})
        if status == REFUTED:
            out["scope"] = "refuted only for the conditions tested: " + "; ".join(tested[:12])
        return out

    # --------------------------------------------------------------- checks
    def _refused(self, st: int, hdrs: Dict[str, str], text: str) -> bool:
        return st in (401, 403) or signed_out(st, hdrs, text)

    def auth(self, r: Route) -> Tuple[str, str]:
        """Missing auth: the route answers an anonymous request as a signed-in user (or admin) would be answered."""
        path, method = concrete(r.path), self.method(r)
        st, hdrs, text = self.send(method, path)
        if self._refused(st, hdrs, text):
            return REFUTED, f"{method} {path} refuses an anonymous request (HTTP {st})"
        if 200 <= st < 300 and not LOGIN_PAGE.search(text):
            baselines = [(name, who) for name, who in (("regular user", self.user1), ("admin", self.admin)) if who]
            if not baselines:
                raise Skip(
                    "an authenticated test user (VIBEAUDIT_USER1 or VIBEAUDIT_ADMIN) to compare against the anonymous 2xx response",
                    f"{method} {path} returned HTTP {st} anonymously, but no authenticated baseline was configured to rule out a public endpoint",
                )
            for name, who in baselines:
                st1, _h, text1 = self.send(method, path, who, context=name)
                if 200 <= st1 < 300 and not _same(text, text1, 0.5):
                    raise Skip(f"an anonymous answer that matches the {name} one (it differs: a public view?)",
                               f"the anonymous answer at {method} {path} differs from the {name} one")
            return CONFIRMED, f"{method} {path} answers an anonymous request with HTTP {st} matching an authenticated baseline"
        raise Skip(f"a 2xx or 401/403 answer to an anonymous {method} {path}",
                   f"{method} {path} answered HTTP {st or 'nothing'}")

    def role(self, r: Route) -> Tuple[str, str]:
        """Admin route: anonymous, then a regular synthetic user, then an admin to show the route works."""
        try:
            status, reason = self.auth(r)
            if status == CONFIRMED:
                return status, reason
        except Skip:
            pass  # the role check below still decides
        if not self.user1:
            raise Skip("a regular test user (VIBEAUDIT_USER1 or --users user1) to test the role check")
        path, method = concrete(r.path), self.method(r)
        st, hdrs, text = self.send(method, path, self.user1, context="regular user")
        if 200 <= st < 300 and not LOGIN_PAGE.search(text):
            return CONFIRMED, f"a regular test user reaches the admin route {method} {path} (HTTP {st})"
        if not self._refused(st, hdrs, text):
            raise Skip(f"a 2xx or 401/403 answer to a regular user at {method} {path}", f"a regular user got HTTP {st or 'nothing'}")
        if not self.admin:
            raise Skip(
                "an admin test account (VIBEAUDIT_ADMIN or --users admin) to verify the route accepts admins",
                f"a regular test user was refused at {method} {path} (HTTP {st}), but no admin context was tested so the route may refuse everyone",
            )
        sta, _h, _t = self.send(method, path, self.admin, context="admin")
        if 200 <= sta < 300:
            return REFUTED, f"a regular user is refused (HTTP {st}) and an admin is served (HTTP {sta}) at {method} {path}"
        raise Skip(f"an admin context that {method} {path} accepts (the admin got HTTP {sta or 'nothing'})",
                   "both the regular user and the admin were refused: the route may be broken, not role-checked")

    def _idor_targets(self, r: Route) -> List[Tuple[str, Optional[Dict[str, str]]]]:
        if PARAM_SEG.search(r.path):
            return [(PARAM_SEG.sub(v, r.path), None) for v in ("1", "2", "3")]
        id_params = [p for p in r.params if re.search(r"(?i)(?:^|_)(?:id|pk|uuid|record|doc|order|account|tenant)$", p)]
        if id_params:
            pname = id_params[0]
            return [(concrete(r.path), {pname: v}) for v in ("1", "2", "3")]
        return []

    def _idor_leaks(self, text1: str, text2: str, text0: str) -> Tuple[bool, str]:
        if self.owner_marker:
            if self.owner_marker in text1 and self.owner_marker in text2 and self.owner_marker not in text0:
                return True, f"unique owner marker `{self.owner_marker}` exposed"
            return False, ""
        if _is_generic_success_body(text1):
            raise Skip(
                "record-specific content or a unique owner marker (VIBEAUDIT_OWNER_MARKER)",
                "generic success response body cannot prove unauthorized record access",
            )
        if _same(text1, text2, 0.95):
            if text0 and _same(text1, text0, 0.95):
                raise Skip("a record that anonymous requests cannot read (this one is public, or the route has no auth at all)")
            return True, "same record-specific body"
        return False, ""

    def idor(self, r: Route) -> Tuple[str, str]:
        """IDOR / tenant isolation: the owner reads a record; a non-owner and a user of another tenant ask for it."""
        others = [(n, u) for n, u in (("non-owner", self.user2), ("other tenant", self.other_tenant)) if u]
        if not (self.user1 and others):
            raise Skip("an owner (VIBEAUDIT_USER1) and a non-owner (VIBEAUDIT_USER2) or another tenant's user "
                       "(VIBEAUDIT_OTHER_TENANT), or --users", "two synthetic test users are needed")
        if self.method(r) != "GET":
            raise Skip("a GET route: only GET routes are tested for cross-user reads")
        targets = self._idor_targets(r)
        if not targets:
            raise Skip("an id in the route path or query parameters to swap between users")
        for path, params in targets:
            st1, _h, text1 = self.send("GET", path, self.user1, params=params, context="owner")
            if not (200 <= st1 < 300) or len(text1) < 2:
                continue
            refused: List[str] = []
            for name, who in others:
                st2, hdrs2, text2 = self.send("GET", path, who, params=params, context=name)
                if st2 in (401, 403, 404) or self._refused(st2, hdrs2, text2):
                    refused.append(f"{name} (HTTP {st2})")
                    continue
                if 200 <= st2 < 300:
                    st0, _h0, text0 = self.send("GET", path, params=params)
                    anon_body = text0 if 200 <= st0 < 300 else ""
                    leaked, proof = self._idor_leaks(text1, text2, anon_body)
                    if leaked:
                        return CONFIRMED, f"the {name} reads the owner's record at {path} (HTTP {st2}, {proof})"
                raise Skip(f"a refusal or the owner's record for the {name} at {path}",
                           f"the {name} got HTTP {st2} with a different body at {path}")
            untested = [n for n in ("non-owner", "other tenant") if n not in dict(others)]
            return REFUTED, (f"the owner's record at {path} is refused to: {', '.join(refused)}"
                             + (f"; not tested: {', '.join(untested)}" if untested else ""))
        raise Skip("a record with id 1, 2 or 3 that the owner (VIBEAUDIT_USER1) can read")

    def _params(self, r: Route, rx: re.Pattern, default: Optional[List[str]] = None) -> List[str]:
        names = [n for n in param_names(r) + list(r.params) if rx.search(n)]
        return list(dict.fromkeys(names or (default or [])))[:4]

    def _canary_file(self) -> Tuple[str, str]:
        token = "vibeaudit-canary-" + secrets.token_hex(8)
        fd, path = tempfile.mkstemp(prefix="vibeaudit-canary-", suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token)
        return path, token

    def traversal(self, r: Route) -> Tuple[str, str]:
        """Path traversal toward a canary file vibeaudit wrote on this machine (local targets only)."""
        if self.canary_file is None:
            raise Skip("a local target: path traversal is tested only against a canary file on this machine")
        names = self._params(r, FILEISH)
        if not names:
            raise Skip("a file-like parameter on the route (none was found)")
        path, token = self.canary_file
        rel = Path(path).resolve()
        payloads = [("absolute path", rel.as_posix()),
                    ("relative ../ path", "../" * 12 + rel.as_posix().split(":", 1)[-1].lstrip("/"))]
        method = self.method(r)
        statuses: List[int] = []
        for name in names:
            for case, p in payloads:
                st, _h, text = self.send(method, concrete(r.path), params={name: p}, context=f"traversal {case}")
                if token in text:
                    return CONFIRMED, f"{name} read the canary file outside the app by {case} (HTTP {st})"
                statuses.append(st)
        if statuses and all(400 <= s < 500 for s in statuses):
            return REFUTED, f"every traversal payload was rejected (HTTP {sorted(set(statuses))})"
        raise Skip("the canary file in the answer, or a 4xx rejection of every payload",
                   f"the canary file was not returned (HTTP {sorted(set(statuses))})")

    def ssrf(self, r: Route) -> Tuple[str, str]:
        """SSRF toward the local canary server only: a loopback address, a local host name and a canary redirect."""
        if not self.local:
            raise Skip("a local target: SSRF is tested only with a canary server on this machine")
        names = self._params(r, URLISH)
        if not names:
            raise Skip("a URL-like parameter on the route (none was found)")
        method = self.method(r)
        port = urllib.parse.urlsplit(self.canary.url).port
        cases = [("private address", f"http://127.0.0.1:{port}/vb4ud1t-ssrf-private", "vb4ud1t-ssrf-private"),
                 ("private host name", f"http://localhost:{port}/vb4ud1t-ssrf-name", "vb4ud1t-ssrf-name"),
                 ("redirect", f"http://127.0.0.1:{port}/vb4ud1t-ssrf-redirect", "vb4ud1t-ssrf-landed")]
        statuses: List[int] = []
        hits: List[str] = []
        for name in names:
            for case, url, mark in cases:
                st, _h, _t = self.send(method, concrete(r.path), params={name: url}, context=f"SSRF {case}")
                for _ in range(10):
                    if any(mark in h for h in self.canary.hits):
                        hits.append(f"{case} via {name}")
                        break
                    time.sleep(0.05)
                statuses.append(st)
            if hits:
                return CONFIRMED, f"the server fetched the local canary: {', '.join(hits)}"
        if all(400 <= s < 500 for s in statuses):
            return REFUTED, f"the app rejected every canary URL (HTTP {sorted(set(statuses))})"
        raise Skip("a fetch of the local canary or a 4xx rejection of every canary URL",
                   "the app did not fetch the canary URL (it may allow only some hosts, or fetch later)")

    def redirect(self, r: Route) -> Tuple[str, str]:
        """Open redirect toward a canary host that does not resolve (nothing is ever fetched)."""
        names = self._params(r, REDIRECTISH, REDIRECT_DEFAULTS) or self._params(r, URLISH)
        method = self.method(r)
        verdicts: List[bool] = []
        for name in names:
            st, hdrs, _t = self.send(method, concrete(r.path), params={name: REDIRECT_CANARY}, context="foreign URL")
            loc = hdrs.get("location", "")
            if _redirects_to_canary(st, loc):
                return CONFIRMED, f"{name} redirects to another site ({loc[:80]})"
            verdicts.append(300 <= st < 500)
        if verdicts and all(verdicts):
            return REFUTED, "the redirect stayed on the site or the canary URL was rejected"
        raise Skip("a redirect answer or a 4xx rejection for the canary URL", "no redirect was observed")

    def cors(self, r: Optional[Route]) -> Tuple[str, str]:
        """CORS: does the app trust a foreign origin? Preflight (OPTIONS) for routes that are not GET."""
        path = concrete(r.path) if r is not None else "/"
        origin = CORS_CANARY_ORIGIN
        if r is not None and self.method(r) != "GET":
            st, hdrs, _t = self.send("OPTIONS", path, {"Origin": origin, "Access-Control-Request-Method": self.method(r)},
                                     context="foreign origin preflight")
        else:
            st, hdrs, _t = self.send("GET", path, {"Origin": origin}, context="foreign origin")
        if not st:
            raise Skip("an answer from the target", "the target did not answer")
        acao, acac = hdrs.get("access-control-allow-origin", ""), hdrs.get("access-control-allow-credentials", "")
        if _origin_allows_canary(acao, acac, origin):
            return CONFIRMED, f"a foreign origin is allowed (Access-Control-Allow-Origin: {acao}, credentials: {acac or 'no'})"
        return REFUTED, f"a foreign origin is not allowed (Access-Control-Allow-Origin: {acao or 'absent'})"

    def rate(self, r: Route) -> Tuple[str, str]:
        """A bounded burst of failing requests, then paced (sustained) ones; a 429 or rate-limit header
        in either refutes the finding."""
        method, path = self.method(r), concrete(r.path)
        wrong = "vibeaudit-verify-" + secrets.token_hex(4)
        names = param_names(r) or ["username", "password"]
        body = json.dumps({n: wrong for n in names}) if method != "GET" else ""
        statuses: List[int] = []
        for phase, count in (("burst", self.burst), ("sustained", self.sustained)):
            for i in range(count):
                if phase == "sustained" and self.sustained_gap:
                    time.sleep(self.sustained_gap)
                st, hdrs, _text = self.send(method, path, {"Content-Type": "application/json"} if body else {},
                                            params=None if body else {n: wrong for n in names}, body=body,
                                            context=f"rate {phase}")
                if st == 429 or any(k.startswith(self.rate_headers) for k in hdrs):
                    return REFUTED, f"rate limited after {i + 1} {phase} requests (HTTP {st})"
                if st not in (200, 400, 401, 403, 422):
                    raise Skip(f"a 2xx, 400, 401, 403, 422 or 429 answer to {method} {path}",
                               f"HTTP {st or 'nothing'} says nothing about rate limiting")
                statuses.append(st)
        return CONFIRMED, (
            f"{self.burst} burst and {self.sustained} sustained requests (gap {self.sustained_gap:.2f}s) "
            f"were all processed (HTTP {sorted(set(statuses))}, no 429); higher thresholds were not tested"
        )


def coverage_markdown() -> str:
    """docs/VERIFY_COVERAGE.md: which rules `vibeaudit verify` probes, what it sends and which conditions it tests."""
    from .rules import RULES

    rows = [f"| {rid} | {RULES[rid].title if rid in RULES else '?'} | `{check}` | {', '.join(PROBES[check][1])} |"
            for rid, check in sorted(CHECKS.items())]
    probes = [f"- `{name}`: {what}." for name, (what, _c) in sorted(PROBES.items())]
    return "\n".join([
        "# `vibeaudit verify` coverage", "",
        "Generated from `src/vibeaudit/verify.py` (CHECKS and PROBES) by `python tools/gen_verify_coverage.py`; "
        "a test fails when it drifts.", "",
        "A rule listed here gets a runtime probe; every other rule gets `not_tested`. A probe ends in "
        "`dynamically_confirmed`, `dynamically_refuted` (only for the conditions it lists as tested), or "
        "`inconclusive` with the exact missing prerequisite (test users, `--allow-writes`, a route, a local target, "
        "a decisive answer).", "",
        f"{len(CHECKS)} rules have a probe.", "",
        "| Rule | Title | Probe | Conditions tested |", "| --- | --- | --- | --- |", *rows, "",
        "## Probes", "", *probes, "",
        "Requests go to the target's host only. SSRF and path traversal aim at local canaries only, so they run only "
        "when the target is on this machine.", ""])


_IMAGE_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:-]{0,199}$")
_MEM_RX = re.compile(r"^\d+[kmgKMG]?$")


def docker_isolation_command(image: str, port: int, cmd: Optional[List[str]] = None,
                             mem_limit: str = "512m", pids_limit: int = 128) -> List[str]:
    """Build a hardened Docker container command with read-only rootfs, dropped caps, and localhost-only port binding."""
    if not isinstance(image, str) or not _IMAGE_RX.fullmatch(image) or image.startswith("-"):
        raise ValueError(f"invalid container image name: {image!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"invalid port: {port!r}")
    if not isinstance(mem_limit, str) or not _MEM_RX.fullmatch(mem_limit):
        raise ValueError(f"invalid memory limit: {mem_limit!r}")
    if isinstance(pids_limit, bool) or not isinstance(pids_limit, int) or not 1 <= pids_limit <= 4096:
        raise ValueError(f"invalid pids limit: {pids_limit!r}")
    extra: List[str] = []
    for arg in cmd or ():
        if not isinstance(arg, str) or "\x00" in arg:
            raise ValueError("invalid command argument")
        extra.append(arg)
    return [
        "docker", "run", "--rm", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true", "--user=65534:65534",
        f"--memory={mem_limit}", f"--pids-limit={pids_limit}",
        "--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
        "-p", f"127.0.0.1:{port}:{port}",
        image, *extra,
    ]


def reproducible_test_case(finding: Finding, verification: Dict[str, object]) -> str:
    """Generate a self-contained plain-ASCII pytest regression test from redacted dynamic verification evidence."""
    safe_name = re.sub(r"[^a-z0-9_]+", "_", f"{finding.rule_id}_{finding.file}_{finding.line}".lower()).strip("_")
    check = _single_line_ascii(verification.get("check") or CHECKS.get(finding.rule_id) or "probe", 40)
    raw_method = str(verification.get("method") or "GET").upper()
    method = raw_method if re.fullmatch(r"[A-Z]{2,16}", raw_method) else "GET"
    path = re.sub(r"[\x00-\x1f\x7f]+", "", str(verification.get("path") or "/"))
    safe_rule = _single_line_ascii(finding.rule_id, 32)
    safe_file = _single_line_ascii(finding.file, 160)
    safe_detail = _single_line_ascii(verification.get("detail") or verification.get("summary") or "reproduced", 120)
    target = re.sub(r"[\x00-\x1f\x7f]+", "", str(verification.get("target") or "http://127.0.0.1:8000"))
    safe_path = path if path.startswith("/") else "/" + path
    return "\n".join([
        "import os",
        "import urllib.parse",
        "import urllib.request",
        "",
        "",
        "class _NoRedirect(urllib.request.HTTPRedirectHandler):",
        "    def redirect_request(self, req, fp, code, msg, headers, newurl):",
        "        return None",
        "",
        "",
        f"def test_reproduce_{safe_name}():",
        f"    # Rule {safe_rule} ({safe_file}:{int(finding.line)}) [{check}]: {safe_detail}",
        f"    base = os.environ.get('VIBEAUDIT_TARGET_URL', {json.dumps(target)})",
        "    parsed = urllib.parse.urlsplit(base)",
        "    assert parsed.scheme in ('http', 'https') and parsed.hostname in ('127.0.0.1', 'localhost', '::1')",
        f"    url = base.rstrip('/') + {json.dumps(safe_path)}",
        f"    req = urllib.request.Request(url, method={json.dumps(method)})",
        "    opener = urllib.request.build_opener(_NoRedirect())",
        "    with opener.open(req, timeout=5) as resp:",
        "        assert resp.status < 400",
        "",
    ])
