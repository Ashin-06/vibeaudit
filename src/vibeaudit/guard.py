"""Per-file isolation and a cooperative time budget.

A repository is untrusted input. One malformed or hostile file must neither crash the whole scan nor
hang it. Every per-file phase runs through `GUARD.run`; long loops call `GUARD.tick()` (directly or via
`finditer`), which raises once the file's budget is spent. The budget is cooperative: it is checked
between regex matches and AST statements, and every module-level regex is tested for linear behaviour
(tests/test_redos.py), so a single step cannot run away.
"""
from __future__ import annotations

import copy
import re
import time
import traceback
from functools import lru_cache
from typing import Any, Callable, Dict, Iterator, List, Optional, Pattern, Tuple, Union


class FileTimeout(Exception):
    pass


# Per-file steps that can be replayed on the next scan of the same Project. Their findings (and the routes
# they publish through Guard.publish) depend only on the files they read (recorded through files.READS), on
# their plain arguments and, for the steps in NEEDS_CONTEXT, on a value the scanner sets in StepMemo.context
# that sums up the project-wide state they read (call graph, auth middleware, settings). Other steps build
# state for later steps or read state derived from every file in ways not captured here, so they always run.
REPLAYABLE = frozenset({"secret scan", "UI checks", "data checks", "JavaScript checks", "Python checks",
                        "API file checks", "agent file checks", "JavaScript completeness checks"})
NEEDS_CONTEXT = frozenset({"JavaScript checks", "Python checks"})


class StepMemo:
    """Findings of replayable steps from the previous scan of a long-lived Project (vibeaudit watch)."""

    def __init__(self) -> None:
        self.entries: Dict[Tuple[Any, ...], Tuple[Dict[str, Any], List[Any], List[Tuple[str, Any]]]] = {}
        self.capture: Optional[List[Any]] = None
        self.effects: Optional[List[Tuple[str, Any]]] = None  # (sink, object) published by the running step
        self.context: Dict[str, Any] = {}  # phase -> hashable summary of the project-wide state it reads
        self.sinks: Dict[str, List[Any]] = {}  # sink name -> this scan's list (routes)
        self.values: Dict[tuple, Any] = {}  # value dependencies already computed in this scan
        self.ran_steps: set = set()  # (phase, file) of the replayable steps that ran (not replayed) in this scan
        self.emit: Optional[Callable[[Any], None]] = None
        self.project: Any = None
        self.replayed = 0
        self.ran = 0

    def clear(self) -> None:
        self.entries.clear()

    def start_scan(self) -> None:
        self.context, self.sinks, self.values, self.ran_steps = {}, {}, {}, set()

    def value(self, key: tuple) -> Any:
        """The current value of a recorded value dependency, computed once per scan (it cannot change
        during one)."""
        from . import files

        if key not in self.values:
            self.values[key] = files.VALUES[key[0]](self.project, *key[1:])
        return self.values[key]

    def record(self, finding: Any) -> None:
        if self.capture is not None:
            self.capture.append(copy.copy(finding))  # before finalize() fills in and changes the original


class Guard:
    def __init__(self) -> None:
        self.memo: Optional[StepMemo] = None
        self.budget = 30.0
        self.project_scale = 1.0  # a project-wide step gets budget * this: repositories differ in size
        self.deadline: Optional[float] = None
        self.skipped: List[str] = []
        self.internal_errors: List[str] = []

    def reset(self, budget: float) -> None:
        self.budget = budget
        self.project_scale = 1.0
        self.deadline = None
        self.skipped = []
        self.internal_errors = []

    def tick(self) -> None:
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise FileTimeout()

    def run(self, where: str, phase: str, fn: Callable, *args):
        """Run fn(*args) for one file (or one project-wide step); never raise."""
        memo = self.memo
        # also inside a project-wide step (it is not replayed itself); never inside a step being recorded
        if memo is not None and phase in REPLAYABLE and memo.capture is None \
                and (phase not in NEEDS_CONTEXT or phase in memo.context):
            return self._memoized(memo, where, phase, fn, args)
        return self._run(where, phase, fn, *args)

    def publish(self, sink: str, target: List[Any], obj: Any) -> None:
        """Append obj to a list that later steps read (routes); a replayed step publishes it again."""
        target.append(obj)
        memo = self.memo
        if memo is not None:
            memo.sinks[sink] = target
            if memo.effects is not None:
                memo.effects.append((sink, copy.deepcopy(obj)))

    def sink(self, name: str, target: List[Any]) -> None:
        """Register this scan's list for a sink before any step that publishes to it can be replayed."""
        if self.memo is not None:
            self.memo.sinks[name] = target

    def _memoized(self, memo: StepMemo, where: str, phase: str, fn: Callable, args: tuple):
        from . import files

        key = (phase, where, memo.context.get(phase)) + tuple(a for a in args if isinstance(a, (bool, int, type(None))))
        hit = memo.entries.get(key)
        if hit is not None and all(memo.value(k) == v if isinstance(k, tuple)
                                   else memo.project._by_rel.get(k) is v for k, v in hit[0].items()) \
                and all(sink in memo.sinks for sink, _obj in hit[2]):
            memo.replayed += 1
            for f in hit[1]:
                memo.emit(copy.copy(f))  # type: ignore[misc]
            for sink, obj in hit[2]:
                memo.sinks[sink].append(copy.deepcopy(obj))
            return None
        memo.ran += 1
        memo.ran_steps.add((phase, where))
        problems = len(self.skipped) + len(self.internal_errors)
        # the step's own file and any file passed in are inputs even when the step only uses text handed to it
        reads = {a.rel: a for a in args if isinstance(a, files.SourceFile)}
        own = memo.project._by_rel.get(where)
        if own is not None:
            reads[where] = own
        memo.capture, memo.effects, files.READS = [], [], reads
        try:
            result = self._run(where, phase, fn, *args)
            if len(self.skipped) + len(self.internal_errors) == problems:  # a stopped step is not remembered
                memo.entries[key] = (files.READS, memo.capture, memo.effects)
            return result
        finally:
            memo.capture, memo.effects, files.READS = None, None, None

    def scale_to(self, files: int) -> None:
        """Give project-wide steps budget * files/500 (at least budget): they read every file, so a fixed
        budget would stop them on any large repository."""
        self.project_scale = max(1.0, files / 500)

    def _run(self, where: str, phase: str, fn: Callable, *args):
        # Every file's step has its own budget, also inside a project-wide step (whose deadline comes back after
        # it); a project-wide step nested in another shares the outer one's.
        outer = self.deadline
        project = where == "<project>"
        budget = self.budget * (self.project_scale if project else 1.0)
        if outer is None or not project:
            self.deadline = time.monotonic() + budget
        try:
            return fn(*args)
        except FileTimeout:
            self.skipped.append(f"{where}: {phase} took longer than {budget:g}s and was stopped")
        except RecursionError:
            self.skipped.append(f"{where}: {phase} skipped, the code is too deeply nested")
        except MemoryError:
            self.skipped.append(f"{where}: {phase} skipped, out of memory")
        except Exception as e:  # noqa: BLE001 - isolation is the point; the error is reported, not hidden
            frames = traceback.extract_tb(e.__traceback__)
            loc = f"{frames[-1].filename.rsplit('vibeaudit', 1)[-1]}:{frames[-1].lineno}" if frames else "<no-tb>"
            self.internal_errors.append(
                f"{where}: {phase}: {type(e).__name__}: {str(e)[:200]} (at {loc})")
        finally:
            self.deadline = outer
        return None


GUARD = Guard()


_PREFIXES: Dict[Tuple[str, int], Optional[Tuple[str, ...]]] = {}


def _literal_prefixes(items: Any) -> Tuple[List[str], bool]:
    """Literal strings one of which starts every match of the parsed pattern `items` (zero-width assertions
    skipped), and whether the whole of `items` was literal."""
    from re import _constants as C  # type: ignore[attr-defined]

    acc = [""]
    for op, av in items:
        if op is C.AT:
            continue
        if op is C.LITERAL:
            acc = [a + chr(av) for a in acc]
            continue
        if op is C.BRANCH or (op is C.SUBPATTERN and not av[1] and not av[2]):
            parts = [_literal_prefixes(alt) for alt in (av[1] if op is C.BRANCH else [av[3]])]
            acc = [a + p for a in acc for got, _ in parts for p in got]
            if len(acc) > 16:
                return [""], False
            if not all(done for _, done in parts):
                return acc, False
            continue
        return acc, False
    return acc, True


def _required(items: Any) -> Optional[List[str]]:
    """Literal strings one of which appears in every match of the parsed pattern `items`: the literal start of
    any mandatory part of it (the longest such set wins), or None when none is known."""
    from re import _constants as C  # type: ignore[attr-defined]

    repeats = (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", C.MAX_REPEAT))
    seq = list(items)
    best: Optional[List[str]] = None

    def consider(cand: Optional[List[str]]) -> None:
        nonlocal best
        if cand and all(cand) and len(cand) <= 16 and (
                best is None or (min(map(len, cand)), -len(cand)) > (min(map(len, best)), -len(best))):
            best = cand

    for i, (op, av) in enumerate(seq):
        if op is C.AT:
            continue
        consider(_literal_prefixes(seq[i:])[0])
        if op is C.SUBPATTERN and not av[1] and not av[2]:
            consider(_required(av[3]))
        elif op in repeats and av[0] >= 1:
            consider(_required(av[2]))
        elif op is C.BRANCH:
            alts = [_required(alt) for alt in av[1]]
            if all(alts):
                consider(sorted({x for alt in alts for x in alt or ()}))
    return best


def required_literals(pattern: str, flags: int) -> Optional[Tuple[str, ...]]:
    """Literals of length >= 3, one of which every match of `pattern` contains, or None when there are none.
    A text containing none of them has no match: the regex need not run over it. For a case-insensitive
    pattern the tuple starts with "" and holds the literals lowercased."""
    key = (pattern, flags)
    if key not in _PREFIXES:
        got: Optional[Tuple[str, ...]] = None
        try:
            from re import _parser  # type: ignore[attr-defined]

            parsed = _parser.parse(pattern, flags)
            lits = _required(parsed)
            if lits and all(len(x) >= 3 for x in lits):
                if not parsed.state.flags & re.IGNORECASE:
                    got = tuple(dict.fromkeys(lits))
                elif all(x.isascii() for x in lits):
                    got = ("",) + tuple(dict.fromkeys(x.lower() for x in lits))  # "" marks: compare lowercased
        except Exception:  # noqa: BLE001 - an unparsable or unusual pattern only loses the shortcut
            got = None
        if len(_PREFIXES) >= 2048:
            _PREFIXES.clear()
        _PREFIXES[key] = got
    return _PREFIXES[key]


@lru_cache(maxsize=8)
def _ascii_lower(text: str) -> Optional[str]:
    return text.lower() if text.isascii() else None


def _absent(lits: Tuple[str, ...], text: str) -> bool:
    """True when `text` cannot hold a match: it contains none of the literals one of which starts every match.
    Case-insensitive literals (marked by a leading "") are compared lowercased, and only for an ASCII text,
    where lowercasing is exactly what the regex engine's case folding does."""
    if lits[0]:
        return not any(x in text for x in lits)
    low = _ascii_lower(text)
    return low is not None and not any(x in low for x in lits[1:])


def finditer(pattern: Union[str, Pattern[str]], text: str, flags: int = 0) -> Iterator["re.Match[str]"]:
    """re.finditer that respects the current file's time budget (and skips a text without the literal every
    match starts with)."""
    src, fl = (pattern, flags) if isinstance(pattern, str) else (pattern.pattern, pattern.flags)
    lits = required_literals(src, fl) if isinstance(src, str) else None
    if lits is not None and _absent(lits, text):
        return
    it = re.finditer(pattern, text, flags) if isinstance(pattern, str) else pattern.finditer(text)
    for m in it:
        GUARD.tick()
        yield m
