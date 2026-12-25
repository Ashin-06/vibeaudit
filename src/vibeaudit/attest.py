"""Signed scan attestations: an in-toto Statement (v1) with a SLSA-style verification-summary predicate, in a DSSE
envelope, saying which commit was scanned, by which vibeaudit and data bundle, under which policy, and whether it
passed.

    vibeaudit scan . --report json:report.json
    vibeaudit attest report.json -o vibeaudit.intoto.json [--sign ssh --key ~/.ssh/id_ed25519 | --sign sigstore]
    vibeaudit attest verify vibeaudit.intoto.json [--allowed-signers FILE --identity ME | --cert-identity ... ]

Signing uses tools the user already trusts, so vibeaudit holds no key material: `ssh-keygen -Y sign` with the
user's own SSH key, or `cosign sign-blob` (sigstore keyless, or cosign's own --key). With neither configured the
statement is written unsigned and says so; `attest verify` refuses an unsigned envelope unless --allow-unsigned.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from importlib import resources
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import __version__
from .model import SEVERITIES, at_least
from .store import cache_dir, loads_json, read_bounded_bytes, run_git, sha256_file, write_atomic

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://github.com/Ashin-06/vibeaudit/blob/main/docs/ATTESTATION.md#format"
VERIFIER_ID = "https://github.com/Ashin-06/vibeaudit"
SSH_NAMESPACE = "vibeaudit-attestation"
TIMEOUT = 120
MAX_REPORT_BYTES = 50 * 1024 * 1024
MAX_ATTESTATION_BYTES = 20 * 1024 * 1024
MAX_SIG_BYTES = 1 * 1024 * 1024
MAX_SIGNATURES = 16


class AttestError(Exception):
    pass


def _reject_cli_arg(value: Optional[str], label: str) -> None:
    if value and (value.startswith("-") or any(ch in value for ch in ("\r", "\n", "\x00"))):
        raise AttestError(f"invalid {label}: {value!r}")


def _safe_file_arg(value: str, label: str) -> str:
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise AttestError(f"invalid {label}: {value!r}")
    return str(Path(value).resolve())


def _strip_remote_creds(raw: str) -> str:
    import urllib.parse

    remote = raw.strip()
    if "://" in remote:
        try:
            parts = urllib.parse.urlsplit(remote)
        except ValueError:
            return re.sub(r"(//)[^/]*@", r"\1", remote)
        if parts.hostname:
            host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
            netloc = f"{host}:{parts.port}" if parts.port is not None else host
            return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
        return re.sub(r"(//)[^/]*@", r"\1", remote)
    return re.sub(r"^[\w.-]+@([^:/]+):", r"https://\1/", remote)


def _decode_ssh_sig(sig_obj: dict) -> bytes:
    raw_sig = sig_obj.get("sig")
    if not isinstance(raw_sig, str) or len(raw_sig) > MAX_SIG_BYTES * 2:
        raise AttestError("malformed SSH signature encoding")
    try:
        decoded = base64.b64decode(raw_sig, validate=True)
    except ValueError:
        raise AttestError("malformed SSH signature encoding") from None
    if len(decoded) > MAX_SIG_BYTES:
        raise AttestError("SSH signature is too large")
    return decoded


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding: what is actually signed."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def data_bundle() -> Dict[str, object]:
    """sha256 of every data file the scan read (shipped, refreshed by `vibeaudit update`, the signed feed and offline
    OSV indexes), and one digest over that list."""
    from . import feed
    from .updater import FILES, data_bytes

    files: Dict[str, str] = {}
    for entry in resources.files("vibeaudit").joinpath("data").iterdir():
        if entry.is_file():
            raw = data_bytes(entry.name) if entry.name in FILES else entry.read_bytes()
            files[f"data/{entry.name}"] = hashlib.sha256(raw).hexdigest()
    extra = [cache_dir() / "data" / feed.FEED, *sorted((cache_dir() / "osv").glob("*.json.gz"))]
    for path in extra:
        if path.is_file():
            files[f"{path.parent.name}/{path.name}"] = sha256_file(path)
    canon = json.dumps(dict(sorted(files.items())), separators=(",", ":")).encode()
    return {"sha256": hashlib.sha256(canon).hexdigest(), "files": dict(sorted(files.items()))}


def _git(repo: Path, *args: str) -> str:
    try:
        out = run_git(args, repo=repo, timeout=30, text=True)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def statement(report_path: Path, repo: Path, fail_on: str = "high") -> dict:
    try:
        raw = read_bounded_bytes(report_path, MAX_REPORT_BYTES)
        report = loads_json(raw)
    except OSError as e:
        raise AttestError(f"{report_path} cannot be read: {e}") from None
    except ValueError as e:
        raise AttestError(f"{report_path} is not a valid JSON report: {e}") from None
    if not isinstance(report, dict) or report.get("tool") != "vibeaudit" or not isinstance(report.get("findings"), list):
        raise AttestError(f"{report_path} is not a vibeaudit JSON report (`vibeaudit scan --report json:FILE`)")
    if fail_on not in (*SEVERITIES[:4], "none"):
        raise AttestError(f"unknown --fail-on {fail_on!r}")
    commit = _git(repo, "rev-parse", "HEAD")
    if not commit:
        raise AttestError(f"{repo} is not a git checkout with a commit; an attestation needs the commit it covers")
    dirty = bool(_git(repo, "status", "--porcelain", "--untracked-files=no"))
    gating = [f for f in report["findings"] if isinstance(f, dict) and f.get("gates", True)
              and f.get("severity") in SEVERITIES and (fail_on != "none" and at_least(f["severity"], fail_on))]
    remote = _strip_remote_creds(_git(repo, "remote", "get-url", "origin"))  # never record credentials
    name = f"git+{remote}" if remote else f"git+{repo.resolve().name}"
    policy = {"fail_on": fail_on, "gates": "findings with gates=true (production context; preview rules only when severe)"}
    meta: dict = report["meta"] if isinstance(report.get("meta"), dict) else {}
    summary_obj: dict = report["summary"] if isinstance(report.get("summary"), dict) else {}
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": name, "digest": {"gitCommit": commit}},
                    {"name": report_path.name, "digest": {"sha256": hashlib.sha256(raw).hexdigest()}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "verifier": {"id": VERIFIER_ID, "version": {"vibeaudit": __version__,
                                                        "report_vibeaudit": str(report.get("version", ""))}},
            "timeVerified": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "resourceUri": f"{name}@{commit}",
            "commit": {"sha": commit, "dirty": dirty},
            "policy": {"content": policy, "digest": {"sha256": hashlib.sha256(
                json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}},
            "dataBundle": data_bundle(),
            "verificationResult": "FAILED" if gating else "PASSED",
            "scan": {"counts": summary_obj.get("counts", {}), "gating_findings": len(gating),
                     "files_scanned": meta.get("files_scanned"), "offline": bool(meta.get("offline")),
                     "partial": bool(meta.get("internal_errors") or meta.get("skipped"))},
        },
    }


# ------------------------------------------------------------------ signing back ends
def _run(cmd: List[str], data: Optional[bytes] = None) -> subprocess.CompletedProcess:
    if not shutil.which(cmd[0]):
        raise AttestError(f"`{cmd[0]}` is not installed")
    try:
        if data is None:
            return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT, check=False)  # noqa: S603 - ssh-keygen/cosign, argv list
        return subprocess.run(cmd, input=data, capture_output=True, timeout=TIMEOUT, check=False)  # noqa: S603 - ssh-keygen/cosign, argv list
    except (OSError, subprocess.SubprocessError) as e:
        raise AttestError(f"`{cmd[0]}` failed: {e}") from None


def _validate_sig_list(raw_sigs: object) -> List[dict]:
    if raw_sigs is None:
        return []
    if not isinstance(raw_sigs, list) or not all(isinstance(s, dict) for s in raw_sigs):
        raise AttestError("malformed signatures list")
    if len(raw_sigs) > MAX_SIGNATURES:
        raise AttestError(f"too many signatures ({len(raw_sigs)} > {MAX_SIGNATURES})")
    return list(raw_sigs)


def _sign(message: bytes, method: str, key: Optional[str]) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        blob = Path(tmp) / "pae.bin"
        if not write_atomic(blob, message):
            raise AttestError("cannot write temporary attestation blob")
        if method == "ssh":
            if not key:
                raise AttestError("--sign ssh needs --key (your SSH private key, or its .pub with an agent)")
            safe_key = _safe_file_arg(key, "--key")
            out = _run(["ssh-keygen", "-Y", "sign", "-n", SSH_NAMESPACE, "-f", safe_key, str(blob)])
            sig = Path(str(blob) + ".sig")
            if out.returncode or not sig.is_file():
                raise AttestError("ssh-keygen could not sign: " + out.stderr.decode("utf-8", "replace").strip())
            return {"keyid": f"ssh:{_ssh_fingerprint(safe_key)}", "sig": base64.b64encode(read_bounded_bytes(sig, MAX_SIG_BYTES)).decode()}
        if method == "sigstore":
            bundle = Path(tmp) / "bundle.json"
            cosign_key = _safe_file_arg(key, "--key") if key else None
            cmd = ["cosign", "sign-blob", "--yes", "--bundle", str(bundle), *(["--key", cosign_key] if cosign_key else []), str(blob)]
            out = _run(cmd)
            if out.returncode or not bundle.is_file():
                raise AttestError("cosign could not sign: " + out.stderr.decode("utf-8", "replace").strip())
            doc = loads_json(read_bounded_bytes(bundle, MAX_ATTESTATION_BYTES).decode("utf-8"))
            if not isinstance(doc, dict):
                raise AttestError("cosign produced a malformed bundle")
            msg_sig = doc.get("messageSignature")
            sig_val = doc.get("base64Signature") or (msg_sig.get("signature", "") if isinstance(msg_sig, dict) else "")
            return {"keyid": "sigstore" if not key else "cosign-key", "sig": sig_val, "sigstoreBundle": doc}
    raise AttestError(f"unknown signing method {method!r} (use ssh or sigstore)")


def _ssh_fingerprint(key: str) -> str:
    safe_key = _safe_file_arg(key, "--key")
    pub = safe_key if safe_key.endswith(".pub") else safe_key + ".pub"
    out = _run(["ssh-keygen", "-l", "-f", pub]) if Path(pub).is_file() else None
    return out.stdout.decode().split()[1] if out is not None and out.returncode == 0 and out.stdout.split() else ""


def envelope(stmt: dict, sign: Optional[str] = None, key: Optional[str] = None) -> dict:
    payload = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode()
    sigs = [_sign(pae(PAYLOAD_TYPE, payload), sign, key)] if sign else []
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(), "signatures": sigs}


# ------------------------------------------------------------------ verification
def _sigstore_bundle(sig_obj: dict) -> dict:
    raw = sig_obj.get("sigstoreBundle")
    if raw is not None and not isinstance(raw, dict):
        raise AttestError("malformed sigstoreBundle")
    return raw or {}


def _verify_sigstore(s: dict, blob: Path, tmp: str, cert_identity: Optional[str], cert_issuer: Optional[str],
                     key: Optional[str]) -> str:
    kid = str(s.get("keyid", ""))
    bundle = Path(tmp) / "bundle.json"
    if not write_atomic(bundle, json.dumps(_sigstore_bundle(s)).encode("utf-8")):
        raise AttestError("cannot write temporary sigstore bundle")
    if kid == "cosign-key":
        if not key:
            raise AttestError("a cosign key signature needs --key PUBLIC_KEY")
        extra = ["--key", _safe_file_arg(key, "--key")]
    else:
        if not (cert_identity and cert_issuer):
            raise AttestError("a sigstore signature needs --cert-identity and --cert-oidc-issuer")
        extra = ["--certificate-identity", cert_identity, "--certificate-oidc-issuer", cert_issuer]
    out = _run(["cosign", "verify-blob", "--bundle", str(bundle), *extra, str(blob)])
    if out.returncode:
        raise AttestError("sigstore signature check failed: " + out.stderr.decode("utf-8", "replace").strip())
    return f"sigstore signature ({cert_identity or key})"


def verify(env: dict, allowed_signers: Optional[str] = None, identity: Optional[str] = None,
           cert_identity: Optional[str] = None, cert_issuer: Optional[str] = None, key: Optional[str] = None,
           allow_unsigned: bool = False) -> Tuple[dict, List[str]]:
    """The statement, and what was checked. Raises AttestError when the envelope is malformed or a check fails."""
    if not isinstance(env, dict) or env.get("payloadType") != PAYLOAD_TYPE or not isinstance(env.get("payload"), str):
        raise AttestError("not a DSSE envelope with an in-toto payload")
    if len(env["payload"]) > MAX_ATTESTATION_BYTES:
        raise AttestError("the payload is too large")
    try:
        payload = base64.b64decode(env["payload"], validate=True)
        stmt = loads_json(payload)
    except ValueError:
        raise AttestError("the payload is not base64-encoded JSON") from None
    if not isinstance(stmt, dict) or stmt.get("_type") != STATEMENT_TYPE or stmt.get("predicateType") != PREDICATE_TYPE:
        raise AttestError("the payload is not a vibeaudit scan statement")
    pred = stmt.get("predicate")
    if not isinstance(pred, dict) or pred.get("verificationResult") not in ("PASSED", "FAILED"):
        raise AttestError("the statement has no verificationResult")
    _reject_cli_arg(identity, "--identity")
    _reject_cli_arg(cert_identity, "--cert-identity")
    _reject_cli_arg(cert_issuer, "--cert-oidc-issuer")
    sigs = _validate_sig_list(env.get("signatures"))
    if not sigs:
        if not allow_unsigned:
            raise AttestError("the attestation is unsigned: nothing proves who made it (pass --allow-unsigned to read it anyway)")
        return stmt, ["unsigned: structure only, authenticity NOT verified"]
    message = pae(PAYLOAD_TYPE, payload)
    checked: List[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        blob = Path(tmp) / "pae.bin"
        if not write_atomic(blob, message):
            raise AttestError("cannot write temporary attestation blob")
        for s in sigs:
            kid = str(s.get("keyid", ""))
            if kid.startswith("ssh:"):
                if not (allowed_signers and identity):
                    raise AttestError("an SSH signature needs --allowed-signers FILE and --identity PRINCIPAL")
                sig = Path(tmp) / "sig"
                if not write_atomic(sig, _decode_ssh_sig(s)):
                    raise AttestError("cannot write temporary SSH signature")
                out = _run(["ssh-keygen", "-Y", "verify", "-f", _safe_file_arg(allowed_signers, "--allowed-signers"),
                            "-I", identity, "-n", SSH_NAMESPACE, "-s", str(sig)], message)
                if out.returncode:
                    raise AttestError("SSH signature check failed: " + out.stderr.decode("utf-8", "replace").strip())
                checked.append(f"SSH signature by {identity} ({kid[4:] or 'key'})")
            elif kid in ("sigstore", "cosign-key"):
                checked.append(_verify_sigstore(s, blob, tmp, cert_identity, cert_issuer, key))
            else:
                raise AttestError(f"unknown signature keyid {kid!r}")
    return stmt, checked
