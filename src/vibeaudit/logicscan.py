"""Logic, authorization and state flaws that a manual audit of three FastAPI audio services found after a clean scan
(all experimental).

DATA025 a route returns a secret or a grading value: expected_*, secret, signature, hmac, embedding, voiceprint
REL025  a request field with no bound drives loops, compute or decoding (generations, population_size, a prompt, a rate)
REL026  decode bomb: an upload is decoded with librosa, soundfile, av, PIL or zipfile with no duration, pixel or member cap
AUTH025 cross-owner mutation: revoke, delete or update by an id from the request body with no owner comparison
AUTH026 short capability id: a random id under 64 bits (uuid4().hex[:8], token_hex(4)) used as a token or lookup key
DATA026 a health or status route without auth returns an inventory (user, speaker or session ids)
REL027  json.loads, model_validate_json or JSON.parse on request input with no try/except, so bad input gives a 500
DATA027 an evidence, custody or audit hash is computed over decoded samples instead of the original bytes
REL028  a request handler constructs a model (from_pretrained, load_model, torch.load, WhisperModel) on every request
"""
from __future__ import annotations

import ast
import re
from collections import defaultdict
from typing import Callable, Dict, Iterator, List, Optional, Set, Tuple, Union

from . import heuristics as H
from .files import Project, SourceFile, py_tree, walk
from .model import Route

Add = Callable[..., None]  # ProjectScanner.add(sf_or_rel, line, rule, message, severity="")
Fn = Union[ast.FunctionDef, ast.AsyncFunctionDef]
FN = (ast.FunctionDef, ast.AsyncFunctionDef)


def _parts(name: str) -> List[str]:
    """`population_size` and `populationSize` -> ["population", "size"]."""
    return [p for p in re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower().split("_") if p]


def _call_name(c: ast.Call) -> str:
    f = c.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""


def _type_name(n: Optional[ast.expr]) -> str:
    """`Foo`, `"Foo"`, `mod.Foo`, `Optional[Foo]`, `Foo | None` -> "Foo"."""
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return n.attr
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value.strip().split("[")[0].split(".")[-1]
    if isinstance(n, ast.Subscript) and _type_name(n.value) in ("Optional", "Union"):
        return _type_name(n.slice.elts[0] if isinstance(n.slice, ast.Tuple) else n.slice)
    if isinstance(n, ast.BinOp):
        left = _type_name(n.left)
        return left if left != "None" else _type_name(n.right)
    return ""


def _kw(c: ast.Call, *names: str) -> bool:
    return any(k.arg in names for k in c.keywords)


class _Py:
    """Parsed non-test Python files of the project, with functions and classes indexed by name."""

    def __init__(self, project: Project):
        self.files: Dict[str, SourceFile] = {}
        self.trees: Dict[str, ast.Module] = {}
        self.funcs: Dict[str, List[Tuple[str, Fn]]] = defaultdict(list)
        self.classes: Dict[str, List[Tuple[str, ast.ClassDef]]] = defaultdict(list)
        self.owner: Dict[int, str] = {}  # id(method) -> its class
        self.var_class: Dict[str, Dict[str, str]] = defaultdict(dict)  # rel -> {`lab` or `self.lab`: class it holds}
        for f in project.files:
            if f.kind != "py" or f.is_test or not f.text:
                continue
            try:
                tree = py_tree(f)
            except (SyntaxError, ValueError, RecursionError):
                continue
            self.files[f.rel], self.trees[f.rel] = f, tree
            for n in walk(tree):
                if isinstance(n, FN):
                    self.funcs[n.name].append((f.rel, n))
                elif isinstance(n, ast.ClassDef):
                    self.classes[n.name].append((f.rel, n))
                    self.owner.update((id(m), n.name) for m in n.body if isinstance(m, FN))
        for rel, tree in self.trees.items():
            for n in walk(tree):
                if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and _call_name(n.value) in self.classes:
                    for t in n.targets:
                        if isinstance(t, (ast.Name, ast.Attribute)):
                            self.var_class[rel][t.id if isinstance(t, ast.Name) else t.attr] = _call_name(n.value)

    def src(self, rel: str, n: ast.AST) -> str:
        return "\n".join(self.files[rel].lines[n.lineno - 1:getattr(n, "end_lineno", n.lineno)])  # type: ignore[attr-defined]

    def handler(self, r: Route) -> Optional[Fn]:
        tree = self.trees.get(r.file)
        if tree is None:
            return None
        for n in walk(tree):
            if isinstance(n, FN) and min([d.lineno for d in n.decorator_list] + [n.lineno]) <= r.line <= n.lineno:
                return n
        return None

    def returns(self, name: str) -> str:
        """The declared return type of the project function `name`, if one definition declares it."""
        return next((t for _, d in self.funcs.get(name, ()) for t in [_type_name(d.returns)] if t), "")

    def fields(self, cls: str) -> List[Tuple[str, ast.AnnAssign]]:
        """Annotated fields of a project class (first definition), base classes in the project included."""
        out: List[Tuple[str, ast.AnnAssign]] = []
        seen: Set[str] = set()
        todo = [cls]
        while todo:
            name = todo.pop()
            if name in seen or name not in self.classes:
                continue
            seen.add(name)
            _, c = self.classes[name][0]
            out += [(s.target.id, s) for s in c.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)]
            todo += [_type_name(b) for b in c.bases]
        return out


def _own_nodes(fn: Fn) -> Iterator[ast.AST]:
    """Nodes of a function body, not of functions or classes nested in it."""
    todo: List[ast.AST] = list(fn.body)
    while todo:
        n = todo.pop()
        yield n
        todo += [c for c in ast.iter_child_nodes(n) if not isinstance(c, (*FN, ast.ClassDef, ast.Lambda))]


def _called(fn: Fn) -> Set[str]:
    return {_call_name(n) for n in _own_nodes(fn) if isinstance(n, ast.Call)} - {""}


def _receiver(c: ast.Call) -> str:
    """`lab` in `lab.run()`, `lab` in `self.lab.run()`, `self` in `self.run()`."""
    v = c.func.value if isinstance(c.func, ast.Attribute) else None
    return v.id if isinstance(v, ast.Name) else v.attr if isinstance(v, ast.Attribute) else ""


def _reach(py: _Py, fn: Fn, depth: int, rel0: str) -> Iterator[Tuple[str, Fn]]:
    """Project functions called from `fn`, transitively up to `depth` calls. A method call is resolved through the
    class its receiver was built from (`lab = Lab()` in the file, or `self`); any other name is followed only when the
    project defines it once."""
    seen: Set[int] = {id(fn)}
    frontier: List[Tuple[str, Fn]] = [(rel0, fn)]
    for _ in range(depth):
        nxt: List[Tuple[str, Fn]] = []
        for rel, f in frontier:
            for c in (n for n in _own_nodes(f) if isinstance(n, ast.Call)):
                defs = py.funcs.get(_call_name(c), [])
                recv = _receiver(c)
                cls = py.owner.get(id(f), "") if recv == "self" else py.var_class.get(rel, {}).get(recv, "")
                if cls:
                    defs = [x for x in defs if py.owner.get(id(x[1])) == cls]
                elif len(defs) != 1:
                    continue
                for r2, d in defs:
                    if id(d) not in seen:
                        seen.add(id(d))
                        nxt.append((r2, d))
                        yield r2, d
        frontier = nxt


def _handlers(py: _Py, routes: List[Route]) -> Iterator[Tuple[Route, Fn]]:
    for r in routes:
        if r.lang == "py":
            fn = py.handler(r)
            if fn is not None:
                yield r, fn


def _params(fn: Fn) -> Set[str]:
    a = fn.args
    return {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}


def _route(r: Route) -> str:
    return f"{'/'.join(r.methods)} {r.path}"


# ------------------------------------------------------------------ DATA025
SECRET_WORDS = (
    "secret", "signature", "hmac", "embedding", "voiceprint",
    "voice_print", "voice_template", "biometric_template", "speaker_vector", "d_vector", "x_vector",
)
NOT_SECRET = ("is", "has", "valid", "verified", "ok", "required", "present", "algorithm", "alg", "scheme", "version",
              "dim", "dims", "dimension", "model", "count", "size", "type", "name", "url", "provider", "status",
              "similarity", "score", "distance", "error", "match", "matched", "threshold", "calibration",
              "sha256", "sha512", "hash", "digest")  # a digest of a template is not the template
JS_JSON_CALL = re.compile(r"(?:res|reply)\s*\.\s*(?:json|send)\s*\(|NextResponse\s*\.\s*json\s*\(")
JS_OBJ_KEY = re.compile(r"""(?:['"](\w+)['"]|\b(\w+))[ \t]*:""")


def _secret_field(name: str) -> bool:
    n = name.lower()
    parts = _parts(name)
    if not (n.startswith("expected_") or any(w in n for w in SECRET_WORDS)):
        return False
    return not any(p in NOT_SECRET for p in parts)


def _excluded(stmt: ast.AnnAssign) -> bool:
    v = stmt.value
    return isinstance(v, ast.Call) and any(k.arg == "exclude" and isinstance(k.value, ast.Constant) and k.value.value
                                           for k in v.keywords)


def _unwrap_response_expr(e: ast.expr) -> ast.expr:
    if isinstance(e, ast.Await):
        e = e.value
    if isinstance(e, ast.Call) and _call_name(e) in ("JSONResponse", "ORJSONResponse", "UJSONResponse"):
        kw_content = next((k.value for k in e.keywords if k.arg == "content"), None)
        if kw_content is not None:
            e = kw_content
        elif e.args:
            e = e.args[0]
    if isinstance(e, ast.Call) and _call_name(e) == "dict" and e.args:
        e = e.args[0]
    return e


def _assigned_source(fn: Fn, name: str) -> Optional[ast.expr]:
    for n in _own_nodes(fn):
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return n.value
        if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.target.id == name and n.value is not None:
            return n.value
    return None


def _model_type(py: _Py, fn: Fn, e: ast.expr) -> Tuple[str, bool]:
    """(class name, dumped with exclude=) of a returned `x.model_dump()`, `x.dict()`, `jsonable_encoder(x)` or `x`."""
    excl = False
    e = _unwrap_response_expr(e)
    if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr in ("model_dump", "dict", "model_dump_json", "json", "to_dict"):
        excl, e = _kw(e, "exclude", "include"), e.func.value
    elif isinstance(e, ast.Call) and _call_name(e) in ("jsonable_encoder", "asdict") and e.args:
        e = e.args[0]
    if isinstance(e, ast.Name):  # `ch = guard.issue_challenge(...)` or `ch = await ...` earlier in the handler
        src = _assigned_source(fn, e.id)
        if src is None:
            return "", excl
        e = _unwrap_response_expr(src)
    if isinstance(e, ast.Call):
        name = _call_name(e)
        return (name if name in py.classes else py.returns(name)), excl
    return "", excl


def _response_model_secrets(py: _Py, fn: Fn, embeds: bool) -> Tuple[bool, List[str]]:
    """Return `(has_response_model, secret_fields_on_response_model)`."""
    for d in fn.decorator_list:
        if not isinstance(d, ast.Call):
            continue
        rm = next((k.value for k in d.keywords if k.arg == "response_model"), None)
        if rm is not None:
            cls = _type_name(rm)
            fields = [n for n, s in py.fields(cls) if _secret_field(n) and not _excluded(s)
                      and not (n == "signature" and cls.startswith("Signed"))
                      and not (embeds and "embedding" in n.lower())] if cls in py.classes else []
            return True, fields
    return False, []


def _js_secret_in_response(routes: List[Route], add: Add, project: Project) -> None:
    from .trustscan import on_sim_app

    for r in routes:
        if r.lang != "js" or on_sim_app(project, r):
            continue
        embeds = "embed" in r.path.lower()
        keys = []
        for m in JS_JSON_CALL.finditer(r.body):
            snippet = r.body[m.end():m.end() + 400]
            for km in JS_OBJ_KEY.finditer(snippet):
                key = km.group(1) or km.group(2) or ""
                if _secret_field(key) and not (embeds and "embedding" in key.lower()):
                    keys.append(key)
        if keys:
            uniq = sorted(set(keys))
            add(r.file, r.line, "DATA025",
                f"{_route(r)} returns the key{'s' if len(uniq) > 1 else ''} {', '.join(uniq)}: "
                "a client reads the server-side secret, expected answer or biometric template.")


def secret_in_response(py: _Py, routes: List[Route], add: Add, project: Project) -> None:
    from .trustscan import on_sim_app

    for r, fn in _handlers(py, routes):
        if on_sim_app(project, r):
            continue  # a separate simulation app hands out its own test challenges on purpose
        embeds = "embed" in r.path.lower()  # an embeddings API returns embeddings by design
        has_rm, rm_fields = _response_model_secrets(py, fn, embeds)
        if has_rm:
            if rm_fields:
                add(r.file, r.line, "DATA025",
                    f"{_route(r)} declares response_model with {', '.join(rm_fields)}: a client reads the server-side "
                    "secret, expected answer or biometric template.")
            continue
        for ret in (n for n in _own_nodes(fn) if isinstance(n, ast.Return)):
            if ret.value is None:
                continue
            keys = sorted({k.value for d in ast.walk(ret.value) if isinstance(d, ast.Dict) for k in d.keys
                           if isinstance(k, ast.Constant) and isinstance(k.value, str) and _secret_field(k.value)
                           and not (embeds and "embedding" in k.value.lower())})
            what = f"the key{'s' if len(keys) > 1 else ''} {', '.join(keys)}" if keys else ""
            if not keys:
                cls, excl = _model_type(py, fn, ret.value)
                fields = [n for n, s in py.fields(cls) if _secret_field(n) and not _excluded(s)
                          and not (n == "signature" and cls.startswith("Signed"))] if cls and not excl else []
                fields = [f for f in fields if not (embeds and "embedding" in f.lower())]
                what = f"`{cls}` with {', '.join(fields)}" if fields else ""
            if what:
                add(r.file, ret.lineno, "DATA025",
                    f"{_route(r)} returns {what}: a client reads the server-side secret, expected answer or biometric "
                    "template, and can forge, replay or pass the check with it.")
                break


# ------------------------------------------------------------------ REL025
COMPUTE_PARTS = {"generations", "generation", "population", "iterations", "iteration", "iters", "steps", "epochs",
                 "rounds", "depth", "samples", "traces", "beam", "beams", "workers", "retries", "repeats", "trials",
                 "duration", "rate", "prompt"}
BOUND_KW = ("ge", "gt", "le", "lt", "max_length", "min_length", "max_items", "max_digits")
SCALARS = {"int": "number", "float": "number", "str": "text"}


def _compute_field(name: str, kind: str, llm: bool) -> bool:
    parts = _parts(name)
    if kind == "text":
        return llm and "prompt" in parts  # a prompt that is only stored is not compute
    return bool(set(parts) & (COMPUTE_PARTS - {"prompt"})) or parts[0] in ("num", "n", "max") or name in ("n", "k", "top_k")


def _unbounded(ann: Optional[ast.expr], default: Optional[ast.expr]) -> str:
    """"number" or "text" for a plain int/float/str with no ge/le/max_length, else ""."""
    kind = SCALARS.get(_type_name(ann), "") if not isinstance(ann, ast.Subscript) or _type_name(ann.value) in ("Optional", "Union") else ""
    if kind and isinstance(default, ast.Call) and _kw(default, *BOUND_KW):
        return ""
    return kind


def _checked(text: str, name: str) -> bool:
    """`if req.generations > 20`, `min(req.n, 10)`, `clamp(...)`: the value is bounded in code."""
    n = re.escape(name)
    return bool(re.search(r"\b" + n + r"\b[ \t]{0,8}[<>]=?[ \t]{0,8}[\dA-Z]|(?<!\w)[\dA-Z][\dA-Z_]{0,60}[ \t]{0,8}[<>]=?[ \t]{0,8}(?:\w{1,40}\.)?" + n
                          + r"\b|\b(?:min|clamp|clip)[ \t]{0,8}\([^)\n]{0,200}\b" + n + r"\b", text))


def unbounded_params(py: _Py, routes: List[Route], add: Add) -> None:
    done: Set[str] = set()
    for r, fn in _handlers(py, routes):
        code = py.src(r.file, fn) + "".join("\n" + py.src(rel, d) for rel, d in _reach(py, fn, 1, r.file))
        a = fn.args
        defaults = [None] * (len(a.args) - len(a.defaults)) + list(a.defaults) + list(a.kw_defaults)
        loose = [p.arg for p, d in zip(a.args + a.kwonlyargs, defaults, strict=False)
                 if (k := _unbounded(p.annotation, d)) and _compute_field(p.arg, k, r.calls_llm) and not _checked(code, p.arg)]
        if loose:
            add(r.file, fn.lineno, "REL025", f"{_route(r)} takes {', '.join(loose)} with no bound (ge/le or max_length): "
                                             "a client can ask for any amount of work.")
        for p, d in zip(a.args + a.kwonlyargs, defaults, strict=False):
            if isinstance(d, ast.Call) and _call_name(d) in ("Depends", "Security"):
                continue  # injected (settings, a service), not the request body
            cls = _type_name(p.annotation)
            if cls in done or cls not in py.classes:
                continue
            done.add(cls)
            rel, c = py.classes[cls][0]
            validated = {k.value for d in ast.walk(c) if isinstance(d, ast.Call) and _call_name(d) in ("field_validator", "validator")
                         for k in d.args if isinstance(k, ast.Constant)}
            if any(isinstance(d, ast.Call) and _call_name(d) in ("model_validator", "root_validator") for d in ast.walk(c)):
                continue
            loose = [n for n, s in py.fields(cls) if (k := _unbounded(s.annotation, s.value)) and _compute_field(n, k, r.calls_llm)
                     and n not in validated and not _checked(code, n)]
            if loose:
                add(rel, c.lineno, "REL025",
                    f"`{cls}` is the request body of {_route(r)}, and {', '.join(loose)} {'has' if len(loose) == 1 else 'have'} "
                    "no bound (Field ge/le or max_length): a client can ask for any number of iterations, any duration "
                    "or a zero rate, and tie up a worker.")


# ------------------------------------------------------------------ REL026
UPLOAD = re.compile(r"\bUploadFile\b|\brequest\.files\b|\bFile\s*\(|\brequest\.(?:body|stream|get_data)\s*\(|\brequest\.data\b")
AUDIO_CAP = re.compile(r"(?i)\bduration\b|\bmax_?(?:samples|frames|seconds|secs|len)\b|\bMAX_\w{0,30}(?:SECONDS|SAMPLES|FRAMES|DURATION)\b|\bframes\s*[<>]")
IMAGE_CAP = re.compile(r"\bMAX_IMAGE_PIXELS\s*=\s*\d|\.size\b|\bwidth\b|\bheight\b|\.thumbnail\s*\(|\.draft\s*\(")
ZIP_CAP = re.compile(r"\bfile_size\b|\bcompress_size\b|(?i:max_?(?:members|files|entries|uncompressed))")


def _decoder(c: ast.Call) -> str:
    f = c.func
    if not isinstance(f, ast.Attribute):
        return "zipfile" if isinstance(f, ast.Name) and f.id == "ZipFile" else ""
    base = f.value.id if isinstance(f.value, ast.Name) else ""
    if base == "librosa" and f.attr == "load":
        return "" if _kw(c, "duration") else "librosa"
    if base in ("sf", "soundfile") and f.attr in ("read", "SoundFile"):
        return "" if _kw(c, "frames", "stop") else "soundfile"
    if base == "av" and f.attr == "open":
        return "av"
    if base == "Image" and f.attr == "open":
        return "PIL"
    if base == "zipfile" and f.attr == "ZipFile":
        return "zipfile"
    return ""


def decode_bomb(py: _Py, routes: List[Route], add: Add) -> None:
    pixels_set = any(IMAGE_CAP.search(f.text or "") and "MAX_IMAGE_PIXELS" in (f.text or "") for f in py.files.values())
    done: Set[int] = set()
    for r, fn in _handlers(py, routes):
        if not r.mutating or not UPLOAD.search(py.src(r.file, fn)):
            continue
        for rel, d in [(r.file, fn), *_reach(py, fn, 3, r.file)]:
            if id(d) in done:
                continue
            done.add(id(d))
            body = py.src(rel, d)
            for c in sorted((n for n in _own_nodes(d) if isinstance(n, ast.Call)), key=lambda n: n.lineno):
                lib = _decoder(c)
                if not lib or not c.args or isinstance(c.args[0], ast.Constant):
                    continue
                cap = {"PIL": IMAGE_CAP, "zipfile": ZIP_CAP}.get(lib, AUDIO_CAP)
                if cap.search(body) or (lib == "PIL" and pixels_set):
                    continue
                limit = {"PIL": "pixel count", "zipfile": "member count and uncompressed size"}.get(lib, "duration")
                add(rel, c.lineno, "REL026",
                    f"{lib} decodes the upload of {_route(r)} with no {limit} cap: a small compressed file within the "
                    "byte limit can expand to gigabytes of samples or pixels and exhaust memory.")
                break


# ------------------------------------------------------------------ AUTH025
MUTATE_CALL = re.compile(r"(?i)\.\s*(?:revoke|delete|remove|destroy|update|cancel|disable|deactivate|archive|rename|transfer|reassign)\w{0,40}\s*\(")
BODY_ID = re.compile(r"\b(?:req|body|payload|data|dto|input|params|request\.json|request\.form|req\.body)\s*(?:\.\s*|\[\s*['\"])(\w{0,40}(?:_id|Id)|id)\b"
                     r"|\b(\w{1,40}_id)\s*:\s*\w+\s*=\s*(?:Form|Body|Query)\s*\(")
ADMIN_GATE = re.compile(r"(?i)require_?\w{0,30}(?:permission|admin|role|scope)|\badmin_?id\b")
PATH_PARAM = re.compile(r"[{<:\[]\w")


def cross_owner_mutation(routes: List[Route], add: Add) -> None:
    for r in routes:
        if not r.mutating or PATH_PARAM.search(r.path) or H.WEBHOOK_PATH.search(r.path):
            continue  # an id in the path is AUTH003's
        m = BODY_ID.search(r.body)
        if not m or not MUTATE_CALL.search(r.body) or H.OWNERSHIP_EVIDENCE.search(r.body) or H.ADMIN_ROLE_EVIDENCE.search(r.body) \
                or ADMIN_GATE.search(r.body):
            continue
        add(r.file, r.line, "AUTH025",
            f"{_route(r)} changes the record whose `{m.group(1) or m.group(2)}` the request names, without comparing "
            "the caller with its owner: anyone who learns or guesses the id can revoke, delete or change another user's record.")


# ------------------------------------------------------------------ AUTH026
SHORT_RANDOM = re.compile(r"uuid4\s*\(\s*\)\s*\.\s*hex\s*\[\s*:\s*(\d{1,3})\s*\]|uuid4\s*\(\s*\)\s*\)\s*\[\s*:\s*(\d{1,3})\s*\]"
                          r"|\btoken_(?:hex|urlsafe|bytes)\s*\(\s*(\d{1,3})\s*\)|\brandomBytes\s*\(\s*(\d{1,3})\s*\)|\bnanoid\s*\(\s*(\d{1,3})\s*\)")
ASSIGNED = re.compile(r"(?<!\w)(?:(?:self|this)\.)?(\w{1,80})['\"]?[ \t]{0,8}(?::[ \t]{0,8}[\w\[\], |]{1,40})?[ \t]{0,8}(?:=(?!=)|:)")
CAP_PARTS = {"token", "secret", "key", "code", "otp", "invite", "share", "reset", "challenge", "consent", "ticket",
             "grant", "capability", "password", "pin", "magic", "link", "access"}


def _bits(m: re.Match) -> int:
    hexn, strn, tok, rb, nano = m.groups()
    return 4 * int(hexn or strn) if (hexn or strn) else 8 * int(tok or rb) if (tok or rb) else 6 * int(nano)


def short_capability_ids(project: Project, routes: List[Route], add: Add) -> None:
    route_text = "\n".join(r.body for r in routes)
    for f in project.files:
        text = f.text or ""
        if f.kind not in ("py", "js") or f.is_test or not SHORT_RANDOM.search(text):
            continue
        for m in SHORT_RANDOM.finditer(text):
            bits = _bits(m)
            if bits >= 64:
                continue
            line = f.line_at(m.start())
            prefix = f.line(line)[:m.start() - (text.rfind("\n", 0, m.start()) + 1)]
            names = [a.group(1) for a in ASSIGNED.finditer(prefix)]
            if not names:
                continue
            name = names[-1]
            # `cid = f"cg-{...}"` then `consent_id=cid` a few lines later: the field name says what it is
            for later in f.lines[line:line + 40]:
                if re.match(r"\s*(?:async\s+)?def\s", later):
                    break
                k = re.search(r"(?<!\w)(\w{1,80})[ \t]{0,8}[=:][ \t]{0,8}(?:self\.)?" + re.escape(name) + r"\b(?![ \t]*[(.\[])", later)
                if k and k.group(1) != name:
                    name = k.group(1)
                    break
            parts = set(_parts(name))
            taken = name.endswith(("_id", "Id")) and re.search(r"\b" + re.escape(name) + r"\b", route_text)
            if parts & CAP_PARTS or taken:
                add(f, line, "AUTH026",
                    f"`{name}` is a random value of only {bits} bits: an id that grants access or is looked up from a "
                    "request needs at least 64 bits (uuid4().hex, secrets.token_urlsafe(16)), or a client can guess live ones.")


# ------------------------------------------------------------------ DATA026
HEALTH_PATH = re.compile(r"(?i)(?:^|/)(?:health[\w-]{0,20}|healthz|status|ready[\w-]{0,20}|readiness|liveness|live|ping|info|version|stats|metrics)/?$")
INVENTORY_PARTS = {"users", "speakers", "accounts", "ids", "tenants", "sessions", "clients", "devices", "members",
                   "customers", "emails", "keys", "tokens", "enrolled", "registered", "voiceprints", "profiles", "list"}
JS_INVENTORY = re.compile(r"(\w{1,60})['\"]?\s*:\s*(?:await\s+)?[\w.]{0,80}?(?:\.keys\s*\(|\.map\s*\(|findMany\s*\(|\.list\w{0,20}\s*\()")


def _inventory_key(k: str) -> bool:
    parts = _parts(k)
    return bool(set(parts) & INVENTORY_PARTS) and not set(parts) & {"count", "total", "num", "size"}


def health_leak(py: _Py, routes: List[Route], add: Add) -> None:
    for r in routes:
        if r.has_auth or not HEALTH_PATH.search(r.path.rstrip("/") or "/") or not any(m in ("GET", "ALL") for m in r.methods):
            continue
        keys: List[str] = []
        fn = py.handler(r) if r.lang == "py" else None
        if fn is not None:
            for ret in (n for n in _own_nodes(fn) if isinstance(n, ast.Return)):
                if not isinstance(ret.value, ast.Dict):
                    continue
                keys += [k.value for k, v in zip(ret.value.keys, ret.value.values, strict=True) if isinstance(k, ast.Constant)
                         and isinstance(k.value, str) and _inventory_key(k.value)
                         and not (isinstance(v, ast.Call) and _call_name(v) == "len") and not isinstance(v, ast.Constant)]
        elif r.lang == "js":
            keys = [m.group(1) for m in JS_INVENTORY.finditer(r.body) if _inventory_key(m.group(1))]
        if keys:
            add(r.file, r.line, "DATA026",
                f"{_route(r)} needs no login and returns {', '.join(sorted(set(keys)))}: anyone can list the enrolled "
                "users or ids. Return status and counts only, and move inventories behind an admin route.")


# ------------------------------------------------------------------ REL027
PARSERS = {"loads": "json.loads", "model_validate_json": "model_validate_json", "parse_raw": "parse_raw",
           "safe_load": "yaml.safe_load", "literal_eval": "ast.literal_eval"}
PARSE_HANDLER = re.compile(r"exception_handler\s*\(\s*(?:\w+\.){0,3}(?:JSONDecodeError|ValueError|ValidationError|Exception)\b")
JS_PARSE = re.compile(r"\bJSON\.parse\s*\(\s*(?:req|request|body|event|ctx|params|query)\b")
JS_TRY = re.compile(r"\btry\s*\{|\.catch\s*\(")


def _try_ranges(fn: Fn) -> List[Tuple[int, int]]:
    return [(t.body[0].lineno, t.body[-1].end_lineno or t.body[-1].lineno) for t in _own_nodes(fn)
            if isinstance(t, ast.Try) and t.handlers]


def unhandled_parse(py: _Py, project: Project, routes: List[Route], add: Add) -> None:
    if any(PARSE_HANDLER.search(f.text or "") for f in py.files.values()):
        return
    for r, fn in _handlers(py, routes):
        params, tries = _params(fn) | {"request"}, _try_ranges(fn)
        for c in sorted((n for n in _own_nodes(fn) if isinstance(n, ast.Call)), key=lambda n: n.lineno):
            name = _call_name(c)
            if name not in PARSERS or (name == "loads" and not (isinstance(c.func, ast.Attribute) and _type_name(c.func.value) == "json")):
                continue
            if not c.args or not {n.id for n in ast.walk(c.args[0]) if isinstance(n, ast.Name)} & params:
                continue
            if any(a <= c.lineno <= b for a, b in tries):
                continue
            add(r.file, c.lineno, "REL027",
                f"{_route(r)} parses request input with {PARSERS[name]} outside try/except: malformed input raises and "
                "the client gets a 500 instead of a 400.")
            break
    for r in routes:
        if r.lang == "js" and JS_PARSE.search(r.body) and not JS_TRY.search(r.body):
            add(r.file, r.line, "REL027", f"{_route(r)} calls JSON.parse on request input outside try/catch: malformed "
                                          "input throws and the client gets a 500 instead of a 400.")


# ------------------------------------------------------------------ DATA027
HASH_CALL = re.compile(r"\bhashlib\.(?:sha\w{1,8}|blake2\w|md5|new)\s*\(")
DECODED = re.compile(r"\.tobytes\s*\(|\.astype\s*\(|\.getdata\s*\(|\.numpy\s*\(")
DECODED_AUDIO_SRC = re.compile(
    r"\b(?:librosa\.load|soundfile\.read|sf\.read|torchaudio\.load|wavfile\.read|readframes|AudioSegment\.from_\w+)\s*\("
    r"|\.tobytes\s*\(|\.astype\s*\(|\.numpy\s*\(|\.getdata\s*\(|\bnp\.asarray\s*\(|\bmemoryview\s*\("
)
EVIDENCE = re.compile(r"(?i)evidence|custody|forensic|provenance|audit|hash_?chain")


def _target_names(node: ast.AST) -> List[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [node.elts[0].id] if node.elts and isinstance(node.elts[0], ast.Name) else []
    return []


def _decoded_vars_in_fn(fn: Fn, f: SourceFile) -> Set[str]:
    decoded: Set[str] = set()
    for _ in range(3):
        for n in _own_nodes(fn):
            if not isinstance(n, (ast.Assign, ast.AnnAssign)) or n.value is None:
                continue
            rhs_line = f.line(n.value.lineno)
            rhs_names = {u.id for u in ast.walk(n.value) if isinstance(u, ast.Name)}
            if DECODED_AUDIO_SRC.search(rhs_line) or (rhs_names & decoded):
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for t in targets:
                    decoded.update(_target_names(t))
    return decoded


def evidence_hash_decoded(py: _Py, add: Add) -> None:
    msg = ("The evidence hash is computed over decoded samples, not the bytes that were received: it cannot "
           "prove which file was submitted, and a different file that decodes the same hashes the same. Hash "
           "the original upload bytes and record that digest.")
    for rel, f in py.files.items():
        text = f.text or ""
        if not EVIDENCE.search(text):
            continue
        flagged: Set[int] = set()
        for m in HASH_CALL.finditer(text):
            line = f.line_at(m.start())
            if DECODED.search(f.line(line)):
                flagged.add(line)
                add(f, line, "DATA027", msg)
        tree = py.trees.get(rel)
        if tree is None:
            continue
        for node in walk(tree):
            if not isinstance(node, FN):
                continue
            decoded = _decoded_vars_in_fn(node, f)
            if not decoded:
                continue
            for c in (n for n in _own_nodes(node) if isinstance(n, ast.Call)):
                if isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name) \
                        and c.func.value.id == "hashlib" and c.lineno not in flagged and c.args:
                    used = {u.id for u in ast.walk(c.args[0]) if isinstance(u, ast.Name)}
                    if used & decoded:
                        flagged.add(c.lineno)
                        add(f, c.lineno, "DATA027", msg)


# ------------------------------------------------------------------ REL028
MODEL_LOAD = re.compile(r"\.from_pretrained\s*\(|\bload_model\s*\(|\btorch\.(?:jit\.)?load\s*\(|\bjoblib\.load\s*\(|\bWhisperModel\s*\("
                        r"|\bSentenceTransformer\s*\(|\bCrossEncoder\s*\(|\bInferenceSession\s*\(|\bspacy\.load\s*\("
                        r"|\bpipeline\s*\(\s*(?:task\s*=\s*)?['\"]")
CACHED = ("lru_cache", "cache", "cached", "cached_property")


def _loads_local(py: _Py, rel: str, fn: Fn) -> Optional[int]:
    """Line of a model built into a local variable (or used inline), so every call builds it again."""
    if any(_type_name(d.func if isinstance(d, ast.Call) else d) in CACHED for d in fn.decorator_list):
        return None
    if any(isinstance(n, ast.Global) for n in _own_nodes(fn)):
        return None
    for n in _own_nodes(fn):
        if isinstance(n, ast.Call) and MODEL_LOAD.search(py.files[rel].line(n.lineno)):
            if _call_name(n) in ("from_pretrained", "load_model", "load", "WhisperModel", "SentenceTransformer", "CrossEncoder",
                                 "InferenceSession", "pipeline"):
                stored = [a for a in _own_nodes(fn) if isinstance(a, (ast.Assign, ast.AnnAssign)) and a.value is n]
                if stored and any(isinstance(t, ast.Attribute) for a in stored for t in (a.targets if isinstance(a, ast.Assign) else [a.target])):
                    continue  # self._model = ...: cached on the instance
                return n.lineno
    return None


def _loads_on_instance(py: _Py, cls: str) -> Optional[Tuple[str, int]]:
    for rel, c in py.classes.get(cls, ())[:1]:
        for n in ast.walk(c):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and MODEL_LOAD.search(py.files[rel].line(n.value.lineno)) \
                    and any(isinstance(t, ast.Attribute) for t in n.targets):
                return rel, n.lineno
    return None


def model_per_request(py: _Py, routes: List[Route], add: Add) -> None:
    for r, fn in _handlers(py, routes):
        where = None
        line = _loads_local(py, r.file, fn)
        if line:
            where = f"{r.file}:{line}"
        for name in sorted(_called(fn)) if where is None else ():
            hit = _loads_on_instance(py, name)
            if hit:
                where = f"`{name}(...)` builds its model on each new instance ({hit[0]}:{hit[1]})"
                break
        if where is None:
            for rel, d in _reach(py, fn, 3, r.file):
                line = _loads_local(py, rel, d)
                if line:
                    where = f"`{d.name}` loads it on every call ({rel}:{line})"
                    break
        if where:
            add(r.file, r.line, "REL028",
                f"{_route(r)} loads a model on every request ({where}): each call pays seconds of load time and "
                "hundreds of MB, so a few concurrent requests exhaust memory. Load it once at startup or cache it.")


# ------------------------------------------------------------------ AUTH034
_CAP_TOKEN_RE = re.compile(r"(?i)(?:finality|capability|approval|grant|commit|promotion)_?token")
_EXPIRY_FIELD_RE = re.compile(r"(?i)\b(?:expires_at|exp|ttl|valid_until|deadline|expiration)\b")
_TIME_CALL_RE = re.compile(r"\b(?:time\.time|monotonic|datetime\.now|utcnow|now)\s*\(")
_CONSUME_FN_RE = re.compile(r"(?i)^_?(?:consume|redeem|verify|use|promote|apply)_?(?:finality|capability|approval|grant|commit)?_?token")


def capability_token_lifecycle(py: _Py, add: Add) -> None:
    """AUTH034: custom capability/finality token missing expiry enforcement on consume/verify."""
    for rel, tree in py.trees.items():
        if not any(_CAP_TOKEN_RE.search(py.files[rel].text or "") for _ in (1,)):
            continue
        for node in walk(tree):
            if isinstance(node, FN) and _CONSUME_FN_RE.search(node.name):
                src = py.src(rel, node)
                if _CAP_TOKEN_RE.search(src) or _CAP_TOKEN_RE.search(node.name):
                    has_exp = bool(_EXPIRY_FIELD_RE.search(src) and _TIME_CALL_RE.search(src))
                    if not has_exp:
                        add(rel, node.lineno, "AUTH034",
                            f"`{node.name}` consumes or verifies a capability/finality token without checking expiration "
                            "against the current time: leaked or stale tokens stay valid indefinitely.")


def run(project: Project, routes: List[Route], add: Add) -> None:
    cross_owner_mutation(routes, add)
    short_capability_ids(project, routes, add)
    py_routes = [r for r in routes if r.lang == "py"]
    has_evidence_py = any(f.kind == "py" and not f.is_test and f.text and EVIDENCE.search(f.text) for f in project.files)
    has_cap_py = any(f.kind == "py" and not f.is_test and f.text and _CAP_TOKEN_RE.search(f.text) for f in project.files)
    if not py_routes and not any(r.lang == "js" for r in routes) and not has_evidence_py and not has_cap_py:
        return
    py = _Py(project)
    evidence_hash_decoded(py, add)
    if has_cap_py:
        capability_token_lifecycle(py, add)
    if not py_routes and not any(r.lang == "js" for r in routes):
        return
    health_leak(py, routes, add)
    unhandled_parse(py, project, routes, add)
    if py_routes:
        secret_in_response(py, py_routes, add, project)
        unbounded_params(py, py_routes, add)
        decode_bomb(py, py_routes, add)
        model_per_request(py, py_routes, add)
    _js_secret_in_response(routes, add, project)
