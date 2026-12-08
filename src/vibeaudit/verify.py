"""`vibeaudit verify`: check static findings against a running app you own, one targeted probe per finding.

Each finding gets a verification status:
- dynamically_confirmed: a probe reproduced it (the request and response are kept as evidence);
- dynamically_refuted: the probe ran and the app defended itself (401/403, a 4xx on the payload, a 429, ...);
- inconclusive: the probe could not decide (no route, no test users, a write needed, an error answer);
- static: no runtime probe exists for the rule.
A finding is never marked confirmed without a probe result.

Safety boundaries (docs/USAGE.md "vibeaudit verify"):
- Only localhost / 127.0.0.1 / ::1, unless --allow-host names the target's host, for a staging app you own.
- GET, HEAD and OPTIONS only; POST, PUT, PATCH and DELETE need --allow-writes. Redirects are never followed.
- Test users are synthetic accounts you create for the test (env or a JSON file), never real people's credentials.
- SSRF and path traversal aim at canaries only: a local canary server and a canary file vibeaudit writes, both on this
  machine, so they are tested only when the target is local. No external host is ever contacted.
- Rate limits are tested with one bounded burst (--burst, 30 at most). Evidence is redacted before it is stored."""
from __future__ import annotations

import json
import os
import re
import secrets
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
from .probe import (FILEISH, LOGOUT_PATH, PARAM_SEG, REDIRECT_CANARY, REDIRECTISH, URLISH, Canary, Target, concrete,
                    param_names, signed_out)

STATIC, CONFIRMED, REFUTED, INCONCLUSIVE = "static", "dynamically_confirmed", "dynamically_refuted", "inconclusive"
READ_ONLY = ("GET", "HEAD", "OPTIONS")
WRITES = ("POST", "PUT", "PATCH", "DELETE")
CHECKS = {
    "AUTH001": "auth", "AUTH017": "auth", "AUTH018": "auth", "JAVA001": "auth", "JAVA003": "auth", "CSHARP001": "auth",
    "AUTH002": "role", "AUTH003": "idor", "AUTH016": "idor", "BE006": "traversal", "BE005": "ssrf", "MCP005": "ssrf",
    "BE008": "redirect", "BE012": "cors", "AUTH010": "rate", "LLM004": "rate",
}
SECRET_HEADER = re.compile(r"(?i)auth|cookie|token|key|secret|session|csrf")
KEEP_RESPONSE = re.compile(r"(?i)^(?:content-type|location|access-control-.*|retry-after|x?-?ratelimit.*|www-authenticate)$")
EVIDENCE_BODY = 300
MAX_BURST = 30
LOGIN_PAGE = re.compile(r"(?i)<form[^>]{0,200}(?:login|sign.?in)|type=.?password")
REDIRECT_DEFAULTS = ["next", "redirect", "url", "return_to"]


class Skip(Exception):
    """The probe cannot run for this finding; the message says why (the finding is inconclusive)."""


def load_users(path: Optional[str] = None) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Headers for two synthetic test users: a JSON file {"user1": {"Header": "value"}, "user2": {...}}, else the
    VIBEAUDIT_USER1 / VIBEAUDIT_USER2 environment variables, one 'Header: value' per line."""
    if path:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise ExploitError(f"cannot read the users file {path}: {e}") from None
        users = [data.get(k) or {} for k in ("user1", "user2")] if isinstance(data, dict) else [{}, {}]
        if not all(isinstance(u, dict) and all(isinstance(v, str) for v in u.values()) for u in users):
            raise ExploitError('the users file must look like {"user1": {"Header": "value"}, "user2": {...}}')
        return dict(users[0]), dict(users[1])
    out = []
    for name in ("VIBEAUDIT_USER1", "VIBEAUDIT_USER2"):
        hdrs: Dict[str, str] = {}
        for line in os.environ.get(name, "").splitlines():
            if line.strip():
                if ":" not in line:
                    raise ExploitError(f"{name} takes 'Header: value' lines, e.g. 'Authorization: Bearer test-user-1'")
                k, v = line.split(":", 1)
                hdrs[k.strip()] = v.strip()
        out.append(hdrs)
    return out[0], out[1]


def make_target(url: str, allow_host: str = "", allow_writes: bool = False, rate: float = 5.0,
                max_requests: int = 400) -> Target:
    """A Target for local hosts, or for the one host --allow-host names; read-only methods unless --allow-writes."""
    try:
        validate_localhost(url)
        own = False
    except ExploitError as e:
        name = urllib.parse.urlsplit(url.strip()).hostname or ""
        if not allow_host or allow_host.lower() != name.lower():
            raise ExploitError(f"{e}. To test a staging app you own, pass --allow-host {name or 'HOST'}") from None
        own = True
    t = Target(url, own, rate, max_requests)
    t.methods = READ_ONLY + (WRITES if allow_writes else ())
    return t


def _exchange(method: str, path: str, headers: Dict[str, str], params: Optional[Dict[str, str]], body: str,
              got: Tuple[int, Dict[str, str], str, float], secrets_seen: List[str]) -> dict:
    def clean(text: str) -> str:
        for s in secrets_seen:
            if s:
                text = text.replace(s, "<REDACTED>")
        return redact(text)

    return {
        "request": {"method": method, "path": path, **({"params": {k: clean(v) for k, v in params.items()}} if params else {}),
                    "headers": {k: "<REDACTED>" if SECRET_HEADER.search(k) else clean(v) for k, v in headers.items()},
                    **({"body": clean(body[:EVIDENCE_BODY])} if body else {})},
        "response": {"status": got[0], "headers": {k: "<REDACTED>" if SECRET_HEADER.search(k) else clean(v)
                                                   for k, v in got[1].items() if KEEP_RESPONSE.match(k)},
                     "body": clean(got[2][:EVIDENCE_BODY]), "seconds": round(got[3], 2)},
    }


class Verifier:
    def __init__(self, target: Target, routes: List[Route], user1: Optional[Dict[str, str]] = None,
                 user2: Optional[Dict[str, str]] = None, burst: int = 12):
        self.t = target
        self.routes = routes
        self.user1, self.user2 = user1 or {}, user2 or {}
        self.burst = max(2, min(MAX_BURST, burst))
        self.local = not target.own
        self.secrets = [v for u in (self.user1, self.user2) for v in u.values()]
        self.log: List[dict] = []

    # ------------------------------------------------------------ plumbing
    def send(self, method: str, path: str, headers: Optional[Dict[str, str]] = None,
             params: Optional[Dict[str, str]] = None, body: str = "") -> Tuple[int, Dict[str, str], str]:
        if method not in self.t.methods:
            raise Skip(f"this check needs a {method} request; pass --allow-writes to send one")
        hdrs = dict(headers or {})
        got = self.t.request(method, path, hdrs, body, params)
        if len(self.log) < 8:
            self.log.append(_exchange(method, path, hdrs, params, body, got, self.secrets))
        return got[0], got[1], got[2]

    def method(self, r: Route) -> str:
        for m in ("GET", "ALL") + WRITES:
            if m in r.methods:
                return "GET" if m == "ALL" else m
        return "GET"

    def run(self, findings: List[Finding]) -> Dict[str, int]:
        counts = {STATIC: 0, CONFIRMED: 0, REFUTED: 0, INCONCLUSIVE: 0}
        self.canary = Canary()
        self.canary_file = self._canary_file() if self.local else None
        try:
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
            return {"status": STATIC, "reason": "no runtime probe exists for this rule"}
        route = route_of(f, self.routes)
        if route is None and check != "cors":
            return {"status": INCONCLUSIVE, "check": check, "reason": "no HTTP route was found for this finding"}
        if route is not None and LOGOUT_PATH.search(route.path):
            return {"status": INCONCLUSIVE, "check": check, "reason": "logout routes are never probed"}
        self.log = []
        fn: Callable[[Optional[Route]], Tuple[str, str]] = getattr(self, check)
        try:
            status, reason = fn(route)
        except (Skip, ExploitError) as e:
            status, reason = INCONCLUSIVE, str(e)
        if status == CONFIRMED and not self.log:  # a confirmation always rests on a recorded probe
            status, reason = INCONCLUSIVE, "no probe result was recorded"
        return {"status": status, "check": check, "reason": reason, "evidence": self.log}

    # --------------------------------------------------------------- checks
    def _refused(self, st: int, hdrs: Dict[str, str], text: str) -> bool:
        return st in (401, 403) or signed_out(st, hdrs, text)

    def auth(self, r: Route) -> Tuple[str, str]:
        """Missing token: the route answers an anonymous request as if signed in."""
        path, method = concrete(r.path), self.method(r)
        st, hdrs, text = self.send(method, path)
        if self._refused(st, hdrs, text):
            return REFUTED, f"{method} {path} refuses an anonymous request (HTTP {st})"
        if 200 <= st < 300 and not LOGIN_PAGE.search(text):
            if self.user1:
                st1, _h, text1 = self.send(method, path, self.user1)
                if 200 <= st1 < 300 and SequenceMatcher(None, text[:4000], text1[:4000]).quick_ratio() < 0.5:
                    return INCONCLUSIVE, "the anonymous answer differs from the signed-in one (a public view?)"
            return CONFIRMED, f"{method} {path} answers an anonymous request with HTTP {st}"
        return INCONCLUSIVE, f"{method} {path} answered HTTP {st or 'nothing'}"

    def role(self, r: Route) -> Tuple[str, str]:
        """Admin route: anonymous first, then a regular synthetic user (another user's token)."""
        status, reason = self.auth(r)
        if status == CONFIRMED or not self.user1:
            return (status, reason) if status == CONFIRMED else (INCONCLUSIVE, reason + "; a regular test user "
                                                                 "(VIBEAUDIT_USER1) is needed to test the role check")
        path, method = concrete(r.path), self.method(r)
        st, hdrs, text = self.send(method, path, self.user1)
        if self._refused(st, hdrs, text):
            return REFUTED, f"a regular test user is refused at {method} {path} (HTTP {st})"
        if 200 <= st < 300:
            return CONFIRMED, f"a regular test user reaches the admin route {method} {path} (HTTP {st})"
        return INCONCLUSIVE, f"a regular test user got HTTP {st or 'nothing'}"

    def idor(self, r: Route) -> Tuple[str, str]:
        """IDOR / tenant isolation: user 2 asks for a record user 1 can read."""
        if not (self.user1 and self.user2):
            raise Skip("two synthetic test users are needed (VIBEAUDIT_USER1 and VIBEAUDIT_USER2, or --users)")
        if self.method(r) != "GET":
            raise Skip("only GET routes are tested for cross-user reads")
        if not PARAM_SEG.search(r.path):
            raise Skip("the route has no id in its path to swap between users")
        for value in ("1", "2", "3"):
            path = PARAM_SEG.sub(value, r.path)
            st1, _h, text1 = self.send("GET", path, self.user1)
            if not (200 <= st1 < 300) or len(text1) < 2:
                continue
            st2, hdrs2, text2 = self.send("GET", path, self.user2)
            if st2 in (401, 403, 404) or self._refused(st2, hdrs2, text2):
                return REFUTED, f"user 2 is refused user 1's record at {path} (HTTP {st2})"
            if 200 <= st2 < 300 and SequenceMatcher(None, text1[:4000], text2[:4000]).quick_ratio() > 0.95:
                st0, _h0, text0 = self.send("GET", path)
                if 200 <= st0 < 300 and SequenceMatcher(None, text1[:4000], text0[:4000]).quick_ratio() > 0.95:
                    return INCONCLUSIVE, f"anonymous requests read {path} too: a public record, or missing auth"
                return CONFIRMED, f"user 2 reads user 1's record at {path} (HTTP {st2}, same body)"
            return INCONCLUSIVE, f"user 2 got HTTP {st2} with a different body at {path}"
        return INCONCLUSIVE, "user 1 could not read a record with id 1, 2 or 3"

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
            raise Skip("path traversal is tested only against a local canary file; the target is not on this machine")
        names = self._params(r, FILEISH)
        if not names:
            raise Skip("no file-like parameter found on the route")
        path, token = self.canary_file
        rel = Path(path).resolve()
        payloads = [rel.as_posix(), "../" * 12 + rel.as_posix().split(":", 1)[-1].lstrip("/")]
        method = self.method(r)
        statuses: List[int] = []
        for name in names:
            for p in payloads:
                st, _h, text = self.send(method, concrete(r.path), params={name: p})
                if token in text:
                    return CONFIRMED, f"{name} read the canary file outside the app (HTTP {st})"
                statuses.append(st)
        if statuses and all(400 <= s < 500 for s in statuses):
            return REFUTED, f"every traversal payload was rejected (HTTP {sorted(set(statuses))})"
        return INCONCLUSIVE, f"the canary file was not returned (HTTP {sorted(set(statuses))})"

    def ssrf(self, r: Route) -> Tuple[str, str]:
        """SSRF toward the local canary server only."""
        if not self.local:
            raise Skip("SSRF is tested only with a local canary server; the target is not on this machine")
        names = self._params(r, URLISH)
        if not names:
            raise Skip("no URL-like parameter found on the route")
        method = self.method(r)
        statuses: List[int] = []
        for name in names:
            before = len(self.canary.hits)
            st, _h, _t = self.send(method, concrete(r.path), params={name: self.canary.url})
            for _ in range(10):
                if len(self.canary.hits) > before:
                    return CONFIRMED, f"the server fetched the local canary URL given in {name} (HTTP {st})"
                time.sleep(0.05)
            statuses.append(st)
        if all(400 <= s < 500 for s in statuses):
            return REFUTED, f"the app rejected the canary URL (HTTP {sorted(set(statuses))})"
        return INCONCLUSIVE, "the app did not fetch the canary URL (it may allow only some hosts, or fetch later)"

    def redirect(self, r: Route) -> Tuple[str, str]:
        """Open redirect toward a canary host that does not resolve (nothing is ever fetched)."""
        names = self._params(r, REDIRECTISH, REDIRECT_DEFAULTS) or self._params(r, URLISH)
        method = self.method(r)
        verdicts: List[bool] = []
        for name in names:
            st, hdrs, _t = self.send(method, concrete(r.path), params={name: REDIRECT_CANARY})
            loc = hdrs.get("location", "")
            if 300 <= st < 400 and "vibeaudit-canary.invalid" in loc.split("?")[0]:
                return CONFIRMED, f"{name} redirects to another site ({loc[:80]})"
            verdicts.append(300 <= st < 500)
        if verdicts and all(verdicts):
            return REFUTED, "the redirect stayed on the site or the canary URL was rejected"
        return INCONCLUSIVE, "no redirect was observed"

    def cors(self, r: Optional[Route]) -> Tuple[str, str]:
        """CORS: does the app trust a foreign origin? Preflight (OPTIONS) for routes that are not GET."""
        path = concrete(r.path) if r is not None else "/"
        origin = "https://evil.vibeaudit-canary.invalid"
        if r is not None and self.method(r) != "GET":
            st, hdrs, _t = self.send("OPTIONS", path, {"Origin": origin, "Access-Control-Request-Method": self.method(r)})
        else:
            st, hdrs, _t = self.send("GET", path, {"Origin": origin})
        if not st:
            return INCONCLUSIVE, "the target did not answer"
        acao, acac = hdrs.get("access-control-allow-origin", ""), hdrs.get("access-control-allow-credentials", "")
        if "vibeaudit-canary.invalid" in acao or (acao == "*" and acac.lower() == "true"):
            return CONFIRMED, f"a foreign origin is allowed (Access-Control-Allow-Origin: {acao}, credentials: {acac or 'no'})"
        return REFUTED, f"a foreign origin is not allowed (Access-Control-Allow-Origin: {acao or 'absent'})"

    def rate(self, r: Route) -> Tuple[str, str]:
        """One bounded burst of failing requests; a 429 or rate-limit header refutes the finding."""
        method, path = self.method(r), concrete(r.path)
        wrong = "vibeaudit-verify-" + secrets.token_hex(4)
        names = param_names(r) or ["username", "password"]
        body = json.dumps({n: wrong for n in names}) if method != "GET" else ""
        statuses: List[int] = []
        for _ in range(self.burst):
            st, hdrs, text = self.send(method, path, {"Content-Type": "application/json"} if body else {},
                                       params=None if body else {n: wrong for n in names}, body=body)
            if st == 429 or any(k.startswith(("ratelimit", "x-ratelimit", "retry-after")) for k in hdrs):
                return REFUTED, f"rate limited after {len(statuses) + 1} requests (HTTP {st})"
            if st not in (200, 400, 401, 403, 422):
                return INCONCLUSIVE, f"HTTP {st or 'nothing'} says nothing about rate limiting"
            statuses.append(st)
        return CONFIRMED, f"{self.burst} requests in a row were processed (HTTP {sorted(set(statuses))}, no 429)"
