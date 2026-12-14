# Scan attestations

`vibeaudit attest` turns a JSON scan report into a verifiable statement: *this commit was scanned by this
vibeaudit, with this data, under this policy, and passed (or failed)*. Store it next to a release, or check it
in a later pipeline step before deploying.

```bash
vibeaudit scan . --report json:report.json --fail-on none
vibeaudit attest report.json -o vibeaudit.intoto.json --sign ssh --key ~/.ssh/id_ed25519
vibeaudit attest verify vibeaudit.intoto.json --allowed-signers allowed_signers --identity ci@example.com --require-pass
```

## Format

The file is a [DSSE](https://github.com/secure-systems-lab/dsse) envelope (`payloadType`
`application/vnd.in-toto+json`) around an [in-toto Statement v1](https://github.com/in-toto/attestation):

- `subject`: the repository (`git+<origin URL>`, credentials removed) with digest `gitCommit`, and the report
  file with its `sha256`.
- `predicateType`: `https://github.com/Ashin-06/vibeaudit/blob/main/docs/ATTESTATION.md#format`.
- `predicate`, modelled on the SLSA Verification Summary Attestation:
  - `verifier.id` and `verifier.version.vibeaudit` (plus the version that wrote the report);
  - `timeVerified`, `resourceUri` (`<subject>@<commit>`), `commit.sha` and `commit.dirty` (tracked files changed);
  - `policy.content` (`fail_on` and the gating rule) and `policy.digest.sha256`;
  - `dataBundle.sha256`: one digest over the sha256 of every data file the scan used (shipped data, files
    refreshed by `vibeaudit update`, the signed threat feed and offline OSV indexes), with the per-file list;
  - `verificationResult`: `FAILED` when a gating finding is at least as severe as `fail_on`, else `PASSED`;
  - `scan`: severity counts, the number of gating findings, files scanned, and whether the scan was offline or
    partial.

## Signing

vibeaudit holds no keys. It signs the DSSE pre-authentication encoding with a tool you already trust:

| `--sign` | Tool | Key |
| --- | --- | --- |
| `ssh` | `ssh-keygen -Y sign`, namespace `vibeaudit-attestation` | `--key`: your SSH private key (or its `.pub` with an agent) |
| `sigstore` | `cosign sign-blob` | keyless through your OIDC identity, or `--key` for a cosign key |

`VIBEAUDIT_ATTEST_SIGN` and `VIBEAUDIT_ATTEST_KEY` set the defaults, for CI. With neither, the statement is
written **unsigned**: `signatures` is empty and the command says so. An unsigned attestation proves nothing about
who made it.

## Verifying

`vibeaudit attest verify FILE` checks the envelope, the statement type and the signature, then prints the result:

- SSH: `--allowed-signers FILE --identity PRINCIPAL` (the `ssh-keygen` allowed-signers format).
- Sigstore keyless: `--cert-identity` and `--cert-oidc-issuer`; cosign key: `--key PUBLIC_KEY`.
- `--allow-unsigned` reads an unsigned one (structure only); without it, unsigned fails.
- `--commit SHA` fails unless the attestation covers that commit; `--require-pass` exits 1 on `FAILED`.

Exit codes: 0 verified, 1 verified but `--require-pass` and FAILED, 2 malformed, unsigned or a bad signature.

## What it does not prove

The attestation says what vibeaudit reported, not that the code is secure. It covers the report you pass in:
verify the report digest if you keep the report, and scan in CI from a clean checkout so `commit.dirty` is false.
