"""Opt-in live check of committed provider secrets (`vibeaudit scan --verify-secrets`): is the key still active?

For each SEC001 finding of a supported provider, one read-only identity call goes to that provider's own API over
HTTPS (GitHub GET /user, OpenAI GET /v1/models, Stripe GET /v1/account, Slack auth.test, AWS STS
GetCallerIdentity). The result is active, inactive or unknown, with rotation steps.

Safety: off by default and only from the command line (a repository's config cannot turn it on); the secret goes
only to the fixed official host for its provider, redirects are refused, nothing about it is logged or stored (it
is re-read from the file for the call and dropped), each distinct secret is checked once, calls are spaced and
capped per scan. Nothing is ever sent for providers not listed here.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple

from .files import Project
from .model import Finding
from .secretscan import AWS_SECRET, PROVIDER_KEYS
from .store import NoRedirectHandler, loads_json, open_no_redirect, validate_http_url

MAX_CHECKS = 20  # per scan
MIN_INTERVAL = 1.0  # seconds between calls
TIMEOUT = 10
WARNING = ("--verify-secrets sends each committed provider key it finds to that provider's own API (one read-only "
           "identity call per key) to see whether it is still active. Use it only on code you are responsible for.")

ROTATE = {
    "github": "Revoke it at github.com/settings/tokens (or the app's settings), create a new token with the least scopes, "
              "and review the account's security log for use of the old one.",
    "openai": "Delete it at platform.openai.com/api-keys, create a new key in a secret store, and check usage for spend "
              "you do not recognise.",
    "stripe": "Roll it in the Stripe Dashboard (Developers > API keys), update the deployments that use it, and review "
              "recent API requests and events.",
    "slack": "Revoke it (auth.revoke, or reinstall the app / regenerate the token in the app settings) and review the "
             "workspace access logs.",
    "aws": "Deactivate and delete the access key in IAM, create a new one only if needed (prefer roles), and review "
           "CloudTrail for calls made with it.",
}
# label prefix in secretscan.PROVIDER_KEYS -> provider
PROVIDERS = {"GitHub token": "github", "GitHub fine-grained token": "github", "OpenAI API key": "openai",
             "Stripe live secret key": "stripe", "Slack token": "slack", "AWS access key id": "aws"}
HOSTS = {"github": "api.github.com", "openai": "api.openai.com", "stripe": "api.stripe.com", "slack": "slack.com",
         "aws": "sts.amazonaws.com"}

Fetch = Callable[[urllib.request.Request], Tuple[int, bytes]]


_NoRedirect = NoRedirectHandler


def _fetch(req: urllib.request.Request) -> Tuple[int, bytes]:
    try:
        with open_no_redirect(req, timeout=TIMEOUT, allow_private=False) as r:  # noqa: S310 - fixed https hosts only, checked in _request
            return r.status, r.read(65536)
    except urllib.error.HTTPError as e:
        return e.code, e.read(65536) if e.fp else b""


def _request(provider: str, url: str, headers: Dict[str, str], data: Optional[bytes] = None) -> urllib.request.Request:
    safe_url = validate_http_url(url)
    parts = urllib.parse.urlsplit(safe_url)
    if parts.scheme.lower() != "https" or (parts.hostname or "").lower() != HOSTS[provider] or parts.port is not None:
        raise ValueError("refusing a non-official endpoint")
    return urllib.request.Request(safe_url, data=data,  # noqa: S310 - https to a fixed official host, checked above
                                  headers={"User-Agent": "vibeaudit-verify-secrets", **headers},
                                  method="POST" if data is not None else "GET")


def _sigv4(key_id: str, secret: str, now: dt.datetime) -> urllib.request.Request:
    """STS GetCallerIdentity signed with AWS Signature Version 4 (us-east-1, the global endpoint)."""
    body = b"Action=GetCallerIdentity&Version=2011-06-15"
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    ctype = "application/x-www-form-urlencoded; charset=utf-8"
    canon_headers = f"content-type:{ctype}\nhost:sts.amazonaws.com\nx-amz-date:{amz}\n"
    signed = "content-type;host;x-amz-date"
    canonical = "\n".join(["POST", "/", "", canon_headers, signed, hashlib.sha256(body).hexdigest()])
    scope = f"{day}/us-east-1/sts/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = ("AWS4" + secret).encode()
    for part in (day, "us-east-1", "sts", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={sig}"
    return _request("aws", "https://sts.amazonaws.com/", {"Content-Type": ctype, "X-Amz-Date": amz,
                                                         "Authorization": auth}, body)


def check(provider: str, secret: str, fetch: Optional[Fetch] = None, aws_secret: str = "",
          now: Optional[dt.datetime] = None) -> Tuple[str, str]:
    """(active | inactive | unknown, what the provider said). Never includes the secret."""
    if any(ch in secret or ch in aws_secret for ch in ("\r", "\n", "\x00")):
        return "unknown", "malformed secret value"
    if provider == "aws":
        if not aws_secret:
            return "unknown", "no matching secret access key in the file, so the key id cannot be checked"
        req = _sigv4(secret, aws_secret, now or dt.datetime.now(dt.timezone.utc))
    elif provider == "slack":
        req = _request("slack", "https://slack.com/api/auth.test", {"Authorization": f"Bearer {secret}"}, b"")
    else:
        url = {"github": "https://api.github.com/user", "openai": "https://api.openai.com/v1/models",
               "stripe": "https://api.stripe.com/v1/account"}[provider]
        req = _request(provider, url, {"Authorization": f"Bearer {secret}"})
    try:
        status, body = (fetch or _fetch)(req)
    except (OSError, ValueError) as e:
        return "unknown", f"the {HOSTS[provider]} check failed ({type(e).__name__})"
    where = f"{HOSTS[provider]} answered HTTP {status}"
    if provider == "slack" and status == 200:
        try:
            doc = loads_json(body)
        except ValueError:
            return "unknown", where
        if not isinstance(doc, dict):
            return "unknown", where
        if doc.get("ok") is True:
            return "active", "slack.com auth.test accepted it"
        err = str(doc.get("error", ""))[:40]
        if err in ("invalid_auth", "token_revoked", "account_inactive", "token_expired", "not_authed"):
            return "inactive", f"slack.com auth.test: {err}"
        return "unknown", f"slack.com auth.test: {err or 'no answer'}"
    if status == 200 or (provider == "stripe" and status == 403):  # 403: a restricted key without that permission
        return "active", where
    if status == 401 or (provider == "aws" and status == 403):
        return "inactive", where
    return "unknown", where  # 429, 5xx, 3xx: rate-limited or unavailable, so no verdict


def run(project: Project, findings: List[Finding], notes: List[str], log: Callable[[str], None] = lambda m: None,
        fetch: Optional[Fetch] = None, sleep: Optional[Callable[[float], None]] = None) -> None:
    seen: Dict[str, Tuple[str, str]] = {}  # sha256 of the secret -> result (the secret itself is not kept)
    calls, last = 0, 0.0
    for f in findings:
        if f.rule_id != "SEC001":
            continue
        found = _secret_for(project, f)
        if found is None:
            continue
        provider, secret, aws_secret = found
        digest = hashlib.sha256(secret.encode()).hexdigest()
        if digest not in seen:
            if calls >= MAX_CHECKS:
                seen[digest] = ("unknown", f"not checked: the limit of {MAX_CHECKS} live checks per scan was reached")
            else:
                wait = MIN_INTERVAL - (time.monotonic() - last)
                if calls and wait > 0:
                    (sleep or time.sleep)(wait)
                seen[digest] = check(provider, secret, fetch, aws_secret)
                calls, last = calls + 1, time.monotonic()
        status, why = seen[digest]
        f.secret_validity = status
        f.message += f" Live check: {status} ({why})." + (f" Rotate: {ROTATE[provider]}" if status != "inactive" else
                                                          " Still remove it from the code and the git history.")
        if status == "active":
            f.severity = "critical"
    if calls:
        notes.append(f"--verify-secrets: {calls} read-only identity call(s) to provider APIs.")
        log(f"verify-secrets: {calls} provider identity call(s)")


def _secret_for(project: Project, f: Finding) -> Optional[Tuple[str, str, str]]:
    """(provider, secret, AWS secret access key or "") re-read from the finding's line; None when not supported."""
    sf = project.get(f.file)
    text = sf.raw_text if sf else None
    if not text or not f.line:
        return None
    line = text.split("\n")[f.line - 1] if f.line <= text.count("\n") + 1 else ""
    for label, rx in PROVIDER_KEYS:
        provider = PROVIDERS.get(label)
        m = rx.search(line) if provider else None
        if provider and m:
            secret = m.group(1) if m.groups() else m.group(0)
            aws = ""
            if provider == "aws":
                am = AWS_SECRET.search(text)
                aws = am.group(1) if am else ""
            return provider, secret, aws
    return None

