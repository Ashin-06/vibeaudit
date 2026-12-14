"""Security claims in a project's README, SECURITY.md and docs, checked against the code and tests (experimental).

Each claim in the fixed lexicon below names the phrases that make it, the code patterns and test names or asserts that
back it, and the rules whose findings contradict it. A claim is
  supported     when a test or a code pattern backs it and no finding contradicts it,
  unsupported   when nothing in the code or tests backs it,
  contradicted  when a finding of one of its rules exists (CLM001).
The match is lexical: a supported claim is backed by something that looks like the control, not proved by it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence

from .files import Project, SourceFile
from .model import Finding


@dataclass(frozen=True)
class Claim:
    id: str
    phrase: "re.Pattern[str]"  # matched against one sentence of prose
    code: "re.Pattern[str]"  # a pattern in non-test source that backs the claim
    test: "re.Pattern[str]"  # a word in a test's name or assert line that backs the claim
    contradicted_by: FrozenSet[str]


def _c(cid: str, phrase: str, code: str, test: str, rules: str) -> Claim:
    return Claim(cid, re.compile(phrase, re.I), re.compile(code), re.compile(test, re.I), frozenset(rules.split()))


LEXICON: List[Claim] = [
    _c("single-use",
       r"\bsingle[- ]use\b|\bone[- ]time[- ](?:use|tokens?|codes?|links?|passwords?)\b|\bcan(?:not|'t)? (?:only )?be (?:re)?used (?:only )?once\b"
       r"|\bcannot be reused\b|\breplay[- ](?:protected|protection|safe|resistant)\b",
       r"(?i)(?<![a-z])used_(?:at|tokens?|nonces?|codes?)\b|\bnonce_?store\b|\bseen_nonces?\b|\bconsumed(?:_at)?\b|\bredeemed(?:_at)?\b"
       r"|\bjti\b|\bmark_?(?:as_?)?used\b|\b(?:GETDEL|getdel)\b",
       r"reuse|replay|single.?use|twice|already.?used|consumed|one.?time",
       "TRUST005 AUTH013 AUTH026"),
    _c("tamper-evident",
       r"\btamper[- ](?:evident|proof|resistant)\b|\bappend[- ]only\b|\bimmutable (?:audit )?(?:log|record|trail)s?\b|\bhash[- ]chain(?:ed)?\b",
       r"(?i)\bprev(?:ious)?_?hash\b|\bhash_?chain\b|\bchain_?hash\b|\bhmac\.new\b|\bcreateHmac\b|\.sign\s*\(|\bsignature\b|\bmerkle\b",
       r"tamper|chain|signature|integrity|hmac|modified",
       "DATA027"),
    _c("never-leaves",
       r"\b(?:data|code|files?|audio|recordings?|prompts?|content|information|pii|keys?|secrets?|nothing)\b[^.\n]{0,30}"
       r"\bnever (?:leaves|leave|is sent|are sent|gets sent|is shared|are shared|is uploaded|are uploaded)\b"
       r"|\bnever leaves (?:your|the) (?:device|machine|server|browser|network|computer)\b"
       r"|\bstays? (?:on|in) (?:your|the) (?:device|machine|server|browser)\b"
       r"|\bno data (?:is |ever )?(?:sent|shared|uploaded|transmitted)\b|\b(?:fully|100%|completely) (?:local|offline|on-device)\b",
       r"(?i)\boffline\s*[=:]\s*True\b|\bno_?network\b|\bblock_?network\b|\bsocket\.socket\s*=|\bnetwork_?disabled\b",
       r"offline|no.?network|egress|never.?sent|not.?sent|leak|exfil",
       "LLM030 SEC010 LLM018 DATA014 BE017"),
    _c("encrypted-at-rest",
       r"\bencrypted at rest\b|\bat[- ]rest encryption\b|\bencrypt(?:s|ed)? (?:all |every |your )?(?:data|files|records|secrets|fields) (?:at rest|on disk|in the database)\b",
       r"\bFernet\b|\bAESGCM\b|\bcreateCipheriv\b|\bEncrypted\w*Field\b|\bpgp_sym_encrypt\b|\bstorage_encrypted\s*=\s*true\b"
       r"|\bserver_side_encryption\w*\b|\bkms_key_id\b|\bencrypted\s*[:=]\s*true\b",
       r"encrypt|ciphertext|decrypt",
       "CFG016 BE014"),
    _c("rate-limited",
       r"\b(?:is|are|be|all|every)\b[^.\n]{0,40}\brate[- ]limited\b|\brate[- ]limit(?:s|ing)? (?:every|all|each|is enforced|is enabled|on (?:all|every))\b"
       r"|\bbrute[- ]force protection\b|\b(?:requests?|logins?|attempts) (?:are|is) throttled\b",
       r"@\w*limiter\.limit\b|\bLimiter\s*\(|\bslowapi\b|\bflask_limiter\b|express-rate-limit|\brateLimit\s*\(|\bRateLimiter\b"
       r"|\bThrottle\w*\s*\(|@throttle\b|\bratelimit\b",
       r"rate.?limit|throttl|too.?many|429|brute",
       "AUTH010 AUTH014 LLM004 REL007 REL008"),
    _c("passwords-hashed",
       r"\bpasswords? (?:are|is) (?:salted and )?hashed\b|\bhashed (?:and salted )?with (?:bcrypt|argon2|scrypt|pbkdf2)\b"
       r"|\bnever stores? (?:plain[- ]?text )?passwords\b",
       r"\bbcrypt\b|\bargon2\b|\bscrypt\b|\bpbkdf2\w*\b|\bmake_password\b|\bgenerate_password_hash\b|\bpasslib\b",
       r"hash|bcrypt|argon|plaintext|password",
       "BE014"),
    _c("csrf-protected",
       r"\bcsrf[- ](?:protected|protection|tokens?|safe)\b|\bprotect(?:s|ed)? against csrf\b|\bcross[- ]site request forgery protection\b",
       r"\bCSRFProtect\b|\bcsrf_?token\b|\bcsurf\b|\bcsrf_exempt\b|\bCsrfViewMiddleware\b|\bdoubleCsrf\b|\bSameSite\s*[=:]\s*['\"]?(?:strict|lax)",
       r"csrf|forgery|samesite",
       "AUTH009 AUTH012"),
    _c("tls-verified",
       r"\bencrypted in transit\b|\btls (?:everywhere|only|is enforced)\b|\bhttps[- ]only\b|\ball (?:traffic|connections) (?:use|over|is encrypted)\b",
       r"\bHSTS\b|Strict-Transport-Security|\bSECURE_SSL_REDIRECT\s*=\s*True\b|\bssl_context\b|\bhttpsOnly\b|\bforce_https\b",
       r"tls|https|ssl|certificate",
       "BE013"),
    _c("injection-safe",
       r"\bparameteri[sz]ed (?:queries|statements|sql)\b|\bprepared statements\b|\b(?:safe from|protected against|prevents?) (?:sql|nosql) injection\b",
       r"\bexecute\s*\([^)\n]*,\s*[(\[]|\$\d\b|\b(?:filter|where)\s*\(\s*\w+\s*=|\bselect\s*\(\s*\w+\s*\)\.where\b",
       r"injection|sqli|parameteri|escape",
       "BE001 BE010"),
    _c("auth-required",
       r"\b(?:all|every) (?:api )?(?:endpoints?|routes?|requests?) (?:require|requires|need|needs) (?:authentication|auth|a (?:valid )?token|login)\b"
       r"|\bauthentication is required (?:for|on) (?:all|every)\b",
       r"\bDepends\s*\(\s*(?:get_current_user|require_\w+|verify_\w+)\b|@login_required\b|\bIsAuthenticated\b|\brequireAuth\b|\bauthMiddleware\b",
       r"unauthori[sz]ed|401|403|without.?(?:auth|token|login)|anonymous|requires?.?auth",
       "AUTH001 TRUST001 AUTH025 AUTH027"),
]

NEGATION = re.compile(r"(?i)\b(?:no|not|never|without|missing|lacks?|unless|if|isn't|aren't|doesn't|don't|cannot)\b[^.\n]{0,30}$")
DOC_PATH = re.compile(r"(?i)^(?:readme[^/]*|security[^/]*|\.github/security[^/]*|docs?/[^/]+(?:/[^/]+)?)\.(?:md|markdown|rst|txt)$")
FENCE = re.compile(r"(?ms)^[ \t]*(```|~~~).*?^[ \t]*\1[ \t]*$|^[ \t]*\|.*$")  # code blocks, tables
META = re.compile(r"(?i)\b(?:promis\w*|claims?|such as|for example|e\.g\.)")  # prose about claims, not a claim
PROSE_EXTS = (".md", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm", ".csv", ".json", ".lock")
SENTENCE = re.compile(r"[^.!?\n]+(?:[.!?]+|$)")
TEST_LINE = re.compile(r"\bdef (test_\w+)|\b(?:it|test|describe)\s*\(\s*['\"`]([^'\"`\n]+)|^\s*(assert\b.*|expect\s*\(.*|self\.assert\w+\(.*)$")
MAX_DOCS = 60


@dataclass
class Found:
    claim: str
    file: str
    line: int
    text: str
    status: str = "unsupported"
    tests: Optional[List[str]] = None  # "file:line" of backing tests
    code: Optional[List[str]] = None  # "file:line" of backing code patterns
    contradictions: Optional[List[str]] = None  # "RULE file:line"

    def as_dict(self) -> dict:
        return {"claim": self.claim, "file": self.file, "line": self.line, "text": self.text, "status": self.status,
                "evidence": {"tests": self.tests or [], "code": self.code or []},
                "contradicted_by": self.contradictions or []}


def extract(project: Project) -> List[Found]:
    """Every lexicon claim made in the project's docs, one per claim and sentence."""
    out: List[Found] = []
    docs = [sf for sf in project.files if DOC_PATH.match(sf.rel)][:MAX_DOCS]
    for sf in docs:
        text = sf.text or ""
        prose = FENCE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)  # keep offsets, drop code and tables
        for m in SENTENCE.finditer(prose):
            sentence = m.group(0)
            if META.search(sentence):
                continue
            for claim in LEXICON:
                hit = claim.phrase.search(sentence)
                if hit and not NEGATION.search(sentence[:hit.start()]):
                    out.append(Found(claim.id, sf.rel, sf.line_at(m.start() + hit.start()), " ".join(sentence.split())[:200]))
    return out


def _evidence(claim: Claim, files: Sequence[SourceFile], limit: int = 3) -> tuple:
    tests: List[str] = []
    code: List[str] = []
    for sf in files:
        text = sf.text or ""
        if not text or DOC_PATH.match(sf.rel) or sf.rel.lower().endswith(PROSE_EXTS):
            continue
        if sf.is_test:
            if len(tests) >= limit:
                continue
            for n, ln in enumerate(text.splitlines(), 1):
                m = TEST_LINE.search(ln)
                if m and claim.test.search(next(g for g in m.groups() if g)):
                    tests.append(f"{sf.rel}:{n}")
                    break
        elif len(code) < limit:
            m = claim.code.search(text)
            if m:
                code.append(f"{sf.rel}:{sf.line_at(m.start())}")
    return tests, code


def check(project: Project, findings: Iterable[Finding], evidence: bool = True) -> List[Found]:
    """Extract the claims and give each a status from the code, the tests and `findings` (without `evidence`, only
    contradicted claims get a final status)."""
    found = extract(project)
    if not found:
        return found
    by_rule: Dict[str, List[str]] = {}
    for f in findings:
        sf = project.get(f.file)
        if f.rule_id != "CLM001" and not (sf is not None and (sf.is_test or sf.is_example)):
            by_rule.setdefault(f.rule_id, []).append(f"{f.rule_id} {f.file}:{f.line}")
    files = [sf for sf in project.files if not sf.is_example]
    cache: Dict[str, tuple] = {}
    lex = {c.id: c for c in LEXICON}
    for fd in found:
        claim = lex[fd.claim]
        fd.contradictions = [x for r in sorted(claim.contradicted_by) for x in by_rule.get(r, [])][:5]
        if not evidence:
            fd.status = "contradicted" if fd.contradictions else "not checked"
            continue
        if fd.claim not in cache:
            cache[fd.claim] = _evidence(claim, files)
        fd.tests, fd.code = cache[fd.claim]
        fd.status = "contradicted" if fd.contradictions else "supported" if fd.tests or fd.code else "unsupported"
    return found


def findings(project: Project, raw: Iterable[Finding]) -> List[Finding]:
    """CLM001 for every contradicted claim, at the sentence that makes it."""
    return [Finding("CLM001", fd.file, fd.line,
                    f"The docs claim {fd.claim} (\"{fd.text}\"), but {', '.join(fd.contradictions or [])} "
                    "contradicts it.", snippet=fd.text)
            for fd in check(project, raw, evidence=False) if fd.status == "contradicted"]
