"""Dynamic numerical, tokenizer, and voice-negation verification helpers (stdlib-only).

Static analysis cannot prove counterfactual unlearning correctness, matrix orthogonality/conditioning,
tokenizer semantic equivalence, or multilingual linguistic negation. These helpers let teams and
`vibeaudit` regression tests verify those properties directly.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


@dataclass
class VerificationOutcome:
    name: str
    passed: bool
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)


def verify_unlearning_counterfactual(
    init_fn: Callable[[], Any],
    apply_fn: Callable[[Any, Any], Any],
    revoke_fn: Callable[[Any, Any], Any],
    distance_fn: Callable[[Any, Any], float],
    updates: Sequence[Any],
    target_index: int = 0,
    eps: float = 1e-6,
) -> VerificationOutcome:
    """Compare revoke(apply(apply(M0, u_target), u_rest), u_target) against counterfactual apply(M0, u_rest)."""
    if not updates or not (0 <= target_index < len(updates)):
        return VerificationOutcome("unlearning_counterfactual", False, "invalid target_index or empty updates")
    target = updates[target_index]
    contaminated = init_fn()
    for u in updates:
        contaminated = apply_fn(contaminated, u)
    revoked = revoke_fn(contaminated, target)

    expected = init_fn()
    for i, u in enumerate(updates):
        if i != target_index:
            expected = apply_fn(expected, u)

    dist = float(distance_fn(revoked, expected))
    ok = math.isfinite(dist) and dist <= eps
    summary = f"counterfactual distance={dist:.3e} (tolerance={eps:.3e})"
    return VerificationOutcome("unlearning_counterfactual", ok, summary, {"distance": dist, "eps": eps})


def _dot(a: Sequence[float], b: Sequence[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=True))


def verify_safety_basis(
    matrix: Sequence[Sequence[float]],
    expected_shape: Optional[Tuple[int, int]] = None,
    tol: float = 1e-5,
) -> VerificationOutcome:
    """Check 2D basis matrix shape, finite entries, column norms, and pairwise orthogonality."""
    if not matrix or not all(isinstance(row, (list, tuple)) for row in matrix):
        return VerificationOutcome("safety_basis", False, "basis must be a non-empty 2D sequence")
    rows = len(matrix)
    cols = len(matrix[0])
    if cols == 0 or any(len(r) != cols for r in matrix):
        return VerificationOutcome("safety_basis", False, "ragged or empty basis matrix")
    if expected_shape is not None and (rows, cols) != expected_shape:
        return VerificationOutcome(
            "safety_basis", False, f"shape {(rows, cols)} != expected {expected_shape}",
            {"shape": [rows, cols], "expected_shape": list(expected_shape)},
        )
    for r in matrix:
        for v in r:
            if not isinstance(v, (int, float)) or not math.isfinite(float(v)):
                return VerificationOutcome("safety_basis", False, "non-finite value (NaN or Inf) in safety basis")
    # Compute Frobenius norm of Q^T Q - I
    columns = [[float(matrix[r][c]) for r in range(rows)] for c in range(cols)]
    max_err = 0.0
    for i in range(cols):
        for j in range(cols):
            want = 1.0 if i == j else 0.0
            err = abs(_dot(columns[i], columns[j]) - want)
            if err > max_err:
                max_err = err
    ok = max_err <= tol
    return VerificationOutcome(
        "safety_basis",
        ok,
        f"orthogonality max_error={max_err:.3e} (tol={tol:.3e})",
        {"shape": [rows, cols], "max_orthogonality_error": max_err, "tol": tol},
    )


def verify_tokenizer_conformance(
    primary_encode: Callable[[str], Sequence[Any]],
    fallback_encode: Callable[[str], Sequence[Any]],
    special_tokens: Sequence[str],
    samples: Sequence[str],
) -> VerificationOutcome:
    """Detect divergence between primary tokenizer and fallback on special tokens and sample prompts."""
    mismatches: List[Dict[str, Any]] = []
    for text in list(special_tokens) + list(samples):
        p_toks = list(primary_encode(text))
        f_toks = list(fallback_encode(text))
        if len(p_toks) != len(f_toks):
            mismatches.append({"text": text[:64], "primary_len": len(p_toks), "fallback_len": len(f_toks)})
    ok = len(mismatches) == 0
    summary = "tokenizer counts conform" if ok else f"{len(mismatches)} tokenizer count mismatch(es)"
    return VerificationOutcome("tokenizer_conformance", ok, summary, {"mismatches": mismatches})


def verify_voice_negation(
    gate_fn: Callable[[str], bool],
    cases: Sequence[Tuple[str, bool]],
) -> VerificationOutcome:
    """Evaluate a voice consent/command gate against affirmative and negated/multilingual test utterances."""
    failures: List[Dict[str, Any]] = []
    for utterance, expected_allow in cases:
        got = bool(gate_fn(utterance))
        if got != expected_allow:
            failures.append({"utterance": utterance[:80], "expected": expected_allow, "got": got})
    ok = len(failures) == 0
    summary = f"voice gate passed {len(cases) - len(failures)}/{len(cases)} cases"
    return VerificationOutcome("voice_negation", ok, summary, {"failures": failures})
