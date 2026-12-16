"""SBOM: every lockfile format read in full, both outputs valid against the official schemas, and the diff."""
import base64
import gzip
import json
from pathlib import Path

import pytest

from vibeaudit import cli, deps, lockfiles, sbom
from vibeaudit.files import Project

try:
    import jsonschema  # type: ignore[import-untyped]
except ImportError:  # a plain checkout: everything but the schema check itself still runs
    jsonschema = None
SCHEMAS = Path(__file__).parent / "schemas"
SRI = "sha512-" + base64.b64encode(bytes(64)).decode()
SHA256 = "ab" * 32


def schema(name):
    return json.loads(gzip.decompress((SCHEMAS / (name + ".gz")).read_bytes()))


class NoSchema:
    @staticmethod
    def iter_errors(_doc):
        return []


def validator(name):
    if jsonschema is None:
        return NoSchema
    from referencing import Registry, Resource

    others = [("http://cyclonedx.org/schema/" + n, Resource.from_contents(schema(n))) for n in ("spdx.schema.json", "jsf-0.82.schema.json")]
    return jsonschema.Draft7Validator(schema(name), registry=Registry().with_resources(others))


CDX, SPDX = validator("bom-1.6.schema.json"), validator("spdx-2.3.schema.json")


def check(inv):
    """Both documents of an inventory, schema-checked, with every reference resolving."""
    cdx, spdx = json.loads(sbom.cyclonedx(inv)), json.loads(sbom.spdx(inv))
    assert [e.message for e in CDX.iter_errors(cdx)] == []
    assert [e.message for e in SPDX.iter_errors(spdx)] == []
    refs = [c["bom-ref"] for c in cdx["components"]] + ["root"]
    assert len(refs) == len(set(refs))
    assert all(d["ref"] in refs and set(d["dependsOn"]) <= set(refs) for d in cdx["dependencies"])
    ids = [p["SPDXID"] for p in spdx["packages"]] + ["SPDXRef-DOCUMENT"]
    assert len(ids) == len(set(ids))
    assert all({r["spdxElementId"], r["relatedSpdxElement"]} <= {*ids, "NONE", "NOASSERTION"} for r in spdx["relationships"])
    return cdx, spdx


def build(root, files):
    for rel, body in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(body if isinstance(body, str) else json.dumps(body, indent=2), encoding="utf-8")
    inv = sbom.collect(Project(root))
    check(inv)
    return inv


NPM_V3 = {
    "package.json": {"name": "app", "version": "2.0.0", "dependencies": {"a": "^1.0.0", "alias": "npm:real@^3.0.0"}, "devDependencies": {"d": "^1"}},
    "package-lock.json": {"lockfileVersion": 3, "packages": {
        "": {"name": "app", "dependencies": {"a": "^1.0.0", "alias": "npm:real@^3.0.0"}, "devDependencies": {"d": "^1"}},
        "node_modules/a": {"version": "1.2.0", "resolved": "https://user:tok@registry.npmjs.org/a/-/a-1.2.0.tgz?x=1", "integrity": SRI, "license": "MIT", "dependencies": {"b": "^1"}},
        "node_modules/a/node_modules/b": {"version": "1.0.0", "integrity": SRI},
        "node_modules/b": {"version": "2.0.0", "integrity": SRI, "dev": True},
        "node_modules/alias": {"name": "real", "version": "3.0.0", "license": "(MIT OR Apache-2.0)"},
        "node_modules/d": {"version": "1.0.0", "dev": True, "dependencies": {"b": "^2"}, "license": "SEE LICENSE IN x"}}},
}
CASES = {  # files -> {name: (version, direct, dev)}, the names `a` depends on
    "npm v3": (NPM_V3, {"a": ("1.2.0", True, False), "real": ("3.0.0", True, False), "d": ("1.0.0", True, True)}, ["pkg:npm/b@1.0.0"]),
    "npm v1": ({"package.json": {"dependencies": {"a": "^1"}}, "package-lock.json": {"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1.2.0", "integrity": SRI, "requires": {"b": "^1"}, "dependencies": {"b": {"version": "1.0.0"}}},
        "b": {"version": "2.0.0", "dev": True}}}}, {"a": ("1.2.0", True, False)}, ["pkg:npm/b@1.0.0"]),
    "pnpm 9": ({"package.json": {"dependencies": {"a": "^1"}, "devDependencies": {"d": "^1"}}, "pnpm-lock.yaml": f"""lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: ^1
        version: 1.2.0(b@1.0.0)
    devDependencies:
      d:
        specifier: ^1
        version: 1.0.0

packages:

  a@1.2.0:
    resolution: {{integrity: {SRI}}}

  '@s/b@1.0.0':
    resolution: {{integrity: {SRI}}}

  d@1.0.0:
    resolution: {{integrity: {SRI}}}

snapshots:

  a@1.2.0(b@1.0.0):
    dependencies:
      '@s/b': 1.0.0

  '@s/b@1.0.0': {{}}

  d@1.0.0: {{}}
"""}, {"a": ("1.2.0", True, False), "@s/b": ("1.0.0", False, False), "d": ("1.0.0", True, True)}, ["pkg:npm/%40s/b@1.0.0"]),
    "pnpm 5": ({"package.json": {"dependencies": {"a": "^1"}}, "pnpm-lock.yaml": f"""lockfileVersion: 5.4

specifiers:
  a: ^1

dependencies:
  a: 1.2.0_b@1.0.0

packages:

  /a/1.2.0_b@1.0.0:
    resolution: {{integrity: {SRI}}}
    dependencies:
      b: 1.0.0
    dev: false

  /b/1.0.0:
    resolution: {{integrity: {SRI}}}
    dev: false
"""}, {"a": ("1.2.0", True, False)}, ["pkg:npm/b@1.0.0"]),
    "yarn 1": ({"package.json": {"dependencies": {"a": "^1"}}, "yarn.lock": f"""# yarn lockfile v1


a@^1, a@^1.1:
  version "1.2.0"
  resolved "https://registry.yarnpkg.com/a/-/a-1.2.0.tgz#{'c' * 40}"
  integrity {SRI}
  dependencies:
    "@s/b" "^1"

"@s/b@^1":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/@s/b/-/b-1.0.0.tgz#{'d' * 40}"
"""}, {"a": ("1.2.0", True, False)}, ["pkg:npm/%40s/b@1.0.0"]),
    "yarn berry": ({"package.json": {"name": "app", "dependencies": {"a": "^1"}}, "yarn.lock": """__metadata:
  version: 8

"a@npm:^1":
  version: 1.2.0
  resolution: "a@npm:1.2.0"
  dependencies:
    b: "npm:^1"
  checksum: 10c0/abc
  languageName: node
  linkType: hard

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    a: "npm:^1"
  languageName: unknown
  linkType: soft

"b@npm:^1":
  version: 1.0.0
  resolution: "b@npm:1.0.0"
  languageName: node
  linkType: hard
"""}, {"a": ("1.2.0", True, False)}, ["pkg:npm/b@1.0.0"]),
    "bun": ({"package.json": {"dependencies": {"a": "^1"}}, "bun.lock": f"""{{
  "lockfileVersion": 1,
  "workspaces": {{ "": {{ "dependencies": {{ "a": "^1", }}, }}, }},
  "packages": {{
    "a": ["a@1.2.0", "", {{ "dependencies": {{ "b": "^1" }} }}, "{SRI}"],
    "a/b": ["b@1.0.0", "", {{}}, "{SRI}"],
    "b": ["b@2.0.0", "", {{}}, "{SRI}"],
  }}
}}
"""}, {"a": ("1.2.0", True, False)}, ["pkg:npm/b@1.0.0"]),
    "poetry": ({"pyproject.toml": '[tool.poetry]\nname = "app"\n[tool.poetry.dependencies]\npython = "^3.11"\nA = "^1"\n[tool.poetry.group.dev.dependencies]\nd = "*"\n',
                "poetry.lock": f"""[[package]]
name = "a"
version = "1.2.0"
optional = false
groups = ["main"]
files = [
    {{file = "a-1.2.0-py3-none-any.whl", hash = "sha256:{SHA256}"}},
    {{file = "a-1.2.0.tar.gz", hash = "sha256:{'cd' * 32}"}},
]

[package.dependencies]
B = ">=1"

[[package]]
name = "b"
version = "1.0.0"
optional = false
groups = ["main"]
files = []

[[package]]
name = "d"
version = "1.0.0"
optional = false
groups = ["dev"]
files = []
"""}, {"a": ("1.2.0", True, False), "d": ("1.0.0", True, True)}, ["pkg:pypi/b@1.0.0"]),
    "uv": ({"pyproject.toml": '[project]\nname = "app"\ndependencies = ["a>=1"]\n[dependency-groups]\ndev = ["d"]\n',
            # an example that uses the project does not need the project's own development group
            "examples/pyproject.toml": '[project]\nname = "demo"\ndependencies = ["app"]\n', "uv.lock": f"""version = 1

[[package]]
name = "a"
version = "1.2.0"
source = {{ registry = "https://pypi.org/simple" }}
dependencies = [{{ name = "b" }}]
sdist = {{ url = "https://files.pythonhosted.org/packages/a-1.2.0.tar.gz", hash = "sha256:{SHA256}", size = 1 }}

[[package]]
name = "app"
source = {{ virtual = "." }}
dependencies = [{{ name = "a" }}]

[package.dev-dependencies]
dev = [{{ name = "d" }}]

[[package]]
name = "b"
version = "1.0.0"
source = {{ registry = "https://pypi.org/simple" }}

[[package]]
name = "d"
version = "1.0.0"
source = {{ git = "https://u:secret@github.com/x/d?rev=main#{'a' * 40}" }}
"""}, {"a": ("1.2.0", True, False), "d": ("1.0.0", True, True)}, ["pkg:pypi/b@1.0.0"]),
    "pdm": ({"pyproject.toml": '[project]\nname = "app"\ndependencies = ["a"]\n', "pdm.lock": '[[package]]\nname = "a"\nversion = "1.2.0"\ngroups = ["default"]\n'
             'dependencies = ["b>=1; python_version > \'3\'"]\n\n[[package]]\nname = "b"\nversion = "1.0.0"\ngroups = ["default"]\n'},
            {"a": ("1.2.0", True, False)}, ["pkg:pypi/b@1.0.0"]),
    "Pipfile": ({"Pipfile": '[packages]\na = "*"\n[dev-packages]\nd = "*"\n', "Pipfile.lock": {
        "default": {"a": {"version": "==1.2.0", "hashes": ["sha256:" + SHA256, "sha256:" + "cd" * 32]}}, "develop": {"d": {"version": "==1.0.0"}}}},
        {"a": ("1.2.0", True, False), "d": ("1.0.0", True, True)}, None),
    "cargo": ({"Cargo.toml": '[package]\nname = "app"\n[dependencies]\na = "1"\n[dev-dependencies]\nd = "1"\n', "Cargo.lock": f"""version = 3

[[package]]
name = "a"
version = "1.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{SHA256}"
dependencies = ["b 1.0.0"]

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["a", "d"]

[[package]]
name = "b"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "b"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "d"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["b 2.0.0"]
"""}, {"a": ("1.2.0", True, False), "d": ("1.0.0", True, True)}, ["pkg:cargo/b@1.0.0"]),
    "composer": ({"composer.json": {"require": {"php": ">=8", "x/a": "^1"}, "require-dev": {"x/d": "^1"}}, "composer.lock": {
        "packages": [{"name": "x/a", "version": "v1.2.0", "license": ["MIT"], "require": {"x/b": "^1", "php": ">=8"}, "dist": {"url": "https://api.github.com/x", "shasum": ""}},
                     {"name": "x/b", "version": "1.0.0"}], "packages-dev": [{"name": "x/d", "version": "1.0.0"}]}},
        {"x/a": ("1.2.0", True, False), "x/d": ("1.0.0", True, True)}, ["pkg:composer/x/b@1.0.0"]),
    "pub": ({"pubspec.yaml": "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  a: ^1.0.0\ndev_dependencies:\n  d: any\n", "pubspec.lock": f"""packages:
  a:
    dependency: "direct main"
    description:
      name: a
      sha256: {SHA256}
      url: "https://pub.dev"
    source: hosted
    version: "1.2.0"
  d:
    dependency: "direct dev"
    description:
      name: d
      url: "https://pub.dev"
    source: hosted
    version: "1.0.0"
"""}, {"a": ("1.2.0", True, False), "d": ("1.0.0", True, True)}, None),
    "bundler": ({"Gemfile": 'source "https://rubygems.org"\ngem "a", "~> 1.0"\ngroup :test do\n  gem "d"\nend\n', "Gemfile.lock": f"""GEM
  remote: https://rubygems.org/
  specs:
    a (1.2.0)
      b (>= 1)
    b (1.0.0-x86_64-linux)
    d (1.0.0)

DEPENDENCIES
  a (~> 1.0)
  d

CHECKSUMS
  a (1.2.0) sha256={SHA256}
"""}, {"a": ("1.2.0", True, False), "d": ("1.0.0", True, True)}, ["pkg:gem/b@1.0.0"]),
    "go": ({"go.mod": "module x\n\nrequire (\n\tgithub.com/X/a v1.2.0\n\tgithub.com/x/b v1.0.0 // indirect\n)\n", "go.sum": "github.com/X/a v1.2.0 h1:" + "A" * 43 + "=\n"},
           {"github.com/X/a": ("v1.2.0", True, False), "github.com/x/b": ("v1.0.0", False, False)}, None),
    "nuget": ({"app.csproj": '<Project><ItemGroup><PackageReference Include="A" Version="1.*" /></ItemGroup></Project>', "packages.lock.json": {"version": 1, "dependencies": {
        "net8.0": {"A": {"type": "Direct", "resolved": "1.2.0", "contentHash": SRI[7:], "dependencies": {"B": "1.0.0"}}, "B": {"type": "Transitive", "resolved": "1.0.0"}}}}},
        {"A": ("1.2.0", True, False)}, ["pkg:nuget/B@1.0.0"]),
    "gradle": ({"build.gradle": 'dependencies {\n  implementation "g:a:1.+"\n  testImplementation "g:d"\n}\n', "gradle.lockfile": "g:a:1.2.0=runtimeClasspath,testRuntimeClasspath\ng:d:1.0.0=testRuntimeClasspath\n"},
               {"g:a": ("1.2.0", True, False), "g:d": ("1.0.0", True, True)}, None),
}


@pytest.mark.parametrize("case", CASES)
def test_lockfile_format(case, tmp_path):
    files, want, edges = CASES[case]
    inv = build(tmp_path, files)
    got = {c.name: (c.version, c.direct, c.dev) for c in inv.components.values()}
    assert {k: got.get(k) for k in want} == want
    assert all(c.version for c in inv.components.values()), "a lockfile resolves every version"
    first = next(c for c in inv.components.values() if c.name == next(iter(want)))
    assert (sorted(first.deps) if first.deps is not None else None) == edges
    assert "secret" not in sbom.cyclonedx(inv) + sbom.spdx(inv) and "tok@" not in sbom.cyclonedx(inv) + sbom.spdx(inv)


def test_hashes_licences_and_scope(tmp_path):
    cdx, spdx = check(build(tmp_path, NPM_V3))
    by = {c["bom-ref"]: c for c in cdx["components"]}
    a = by["pkg:npm/a@1.2.0"]
    assert a["hashes"] == [{"alg": "SHA-512", "content": "00" * 64}] and a["licenses"] == [{"license": {"id": "MIT"}}] and a["scope"] == "required"
    assert a["externalReferences"] == [{"type": "distribution", "url": "https://registry.npmjs.org/a/-/a-1.2.0.tgz"}]
    assert by["pkg:npm/real@3.0.0"]["licenses"] == [{"expression": "(MIT OR Apache-2.0)"}]
    assert by["pkg:npm/d@1.0.0"]["licenses"] == [{"license": {"name": "SEE LICENSE IN x"}}] and by["pkg:npm/d@1.0.0"]["scope"] == "excluded"
    assert cdx["metadata"]["component"] == {"type": "application", "bom-ref": "root", "name": "app", "version": "2.0.0"}
    declared = {p["name"]: p["licenseDeclared"] for p in spdx["packages"]}
    assert declared["real"] == "(MIT OR Apache-2.0)" and declared["d"] == spdx["hasExtractedLicensingInfos"][0]["licenseId"]


def test_artifact_hashes_are_not_given_as_the_components_own(tmp_path):
    cdx, _ = check(build(tmp_path, CASES["poetry"][0]))
    a = next(c for c in cdx["components"] if c["name"] == "a")
    assert "hashes" not in a and [r["url"] for r in a["externalReferences"]] == ["a-1.2.0-py3-none-any.whl", "a-1.2.0.tar.gz"]


def test_unresolved_versions_are_marked_not_guessed(tmp_path):
    inv = build(tmp_path, {"requirements.txt": "flask>=2\nrequests==2.32.3 \\\n    --hash=sha256:" + SHA256 + "\n-r other.txt\ngit+https://t:secret@github.com/x/y#egg=y\n",
                           "package.json": {"dependencies": {"left-pad": "^1.0.0", "exact": "1.2.3"}},
                           "pom.xml": "<dependency><groupId>g</groupId><artifactId>m</artifactId></dependency>"})
    cdx, spdx = check(inv)
    got = {c["name"]: (c.get("version"), [p["value"] for p in c["properties"] if p["name"] == "vibeaudit:requested"]) for c in cdx["components"]}
    assert got == {"flask": (None, [">=2"]), "requests": ("2.32.3", []), "y": (None, []), "left-pad": (None, ["^1.0.0"]), "exact": ("1.2.3", []), "m": (None, [])}
    assert "versionInfo" not in next(p for p in spdx["packages"] if p["name"] == "flask")
    assert next(d for d in cdx["dependencies"] if d["ref"] == "root")["dependsOn"] and len(cdx["dependencies"]) == 1  # no graph is claimed for the rest
    assert "secret" not in json.dumps([cdx, spdx])


HOSTILE = [
    {}, {"package.json": "[]", "package-lock.json": "null"}, {"package.json": "{", "package-lock.json": "{" * 5000},
    {"package.json": {"dependencies": ["a"], "name": 3}, "package-lock.json": {"packages": {"node_modules/a": 1, "": {"dependencies": 2}, "node_modules/b": {"version": 3, "integrity": ["x"], "license": {"type": 1}}}}},
    {"package.json": {"dependencies": {"../../etc/passwd": "file:/etc", 'a"b\n': "1.0.0", "": "1.0.0", "\u202eevil": "^1"}}},
    {"pyproject.toml": "project = 3\n[tool]\npoetry = []\nuv = 1\n", "poetry.lock": 'package = "x"\nmetadata = 1\n'},
    {"uv.lock": '[[package]]\nname = "a"\nversion = 1\nsource = 3\ndependencies = [1, {name = 2}]\nwheels = [3]\n', "Cargo.lock": '[[package]]\nname = "b"\ndependencies = 1\n'},
    {"pnpm-lock.yaml": "importers:\n  .: x\npackages:\n  /:\n  a@: 1\n  ? b\n" + "".join(" " * i + "k:\n" for i in range(800)), "package.json": "{}"},
    {"yarn.lock": 'a@^1:\n  version\n    x y\n  dependencies:\n"unclosed@1\n', "composer.lock": {"packages": [1, {"name": "a"}, {"name": "x/y", "license": 3, "require": []}]}},
    {"Gemfile.lock": "GEM\n  specs:\n      orphan\n    a\nCHECKSUMS\n  zz (1) sha256=" + SHA256 + "\n", "packages.lock.json": {"dependencies": {"x": {"a": 1}}}},
    {"Pipfile.lock": {"default": {"a": 1, "b": {"hashes": [1], "version": 2}}, "_meta": {"sources": [1]}}, "go.mod": "require (\n", "bun.lock": '{"packages": {"a": [], "b": ["x"], "c": ["@@@"]}}'},
    {"gradle/libs.versions.toml": 'versions = 3\n[libraries]\na = 1\nb = "bad"\nc = {module = 2, version = {ref = 9}}\nd = {group = "g", name = ""}\n[plugins]\np = 4\nq = {id = ""}\n'},
    {"gradle/libs.versions.toml": "[libraries\nnot valid toml ===\n"},
]


@pytest.mark.parametrize("i", range(len(HOSTILE)))
def test_empty_and_hostile_manifests(i, tmp_path):
    build(tmp_path, HOSTILE[i])


def test_a_cycle_and_a_deep_chain(tmp_path):
    n = 3000
    pk = {f"node_modules/p{i}": {"version": "1.0.0", "dependencies": {f"p{(i + 1) % n}": "*"}} for i in range(n)}
    inv = build(tmp_path, {"package.json": {"dependencies": {"p0": "*"}}, "package-lock.json": {"packages": {"": {"dependencies": {"p0": "*"}}, **pk}}})
    assert len(inv.components) == n


def test_test_fixtures_are_not_dependencies(tmp_path):
    assert not build(tmp_path, {"tests/fixtures/app/package.json": {"dependencies": {"a": "1.0.0"}}, "tests/fixtures/app/package-lock.json": {"packages": {"node_modules/a": {"version": "1.0.0"}}}}).components


def test_same_input_same_bytes(tmp_path, monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    a, b = build(tmp_path / "one" / "app", NPM_V3), build(tmp_path / "two" / "app", dict(reversed(NPM_V3.items())))
    assert sbom.cyclonedx(a) == sbom.cyclonedx(b) and sbom.spdx(a) == sbom.spdx(b)
    assert "timestamp" not in json.loads(sbom.cyclonedx(a))["metadata"]
    assert str(tmp_path) not in sbom.cyclonedx(a) + sbom.spdx(a)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    assert json.loads(sbom.cyclonedx(build(tmp_path / "one" / "app", {})))["metadata"]["timestamp"] == "2023-11-14T22:13:20Z"


def test_known_licence_ids_are_official():
    assert sbom.SPDX_IDS <= set(schema("spdx.schema.json")["enum"])


@pytest.mark.parametrize("text, kind", [("MIT", "id"), ("MIT OR Apache-2.0", "expression"), ("(MIT AND (ISC OR MIT))", "expression"), ("MIT OR", "name"),
                                        ("GPL", "name"), ("MIT, ISC", "name"), ("(" * 400 + "MIT" + ")" * 400, "name"), ("UNLICENSED", "name")])
def test_licence_kinds(text, kind):
    assert sbom.license_kind(text) == kind


@pytest.mark.parametrize("raw, clean", [
    ("https://u:p@h.example/a?token=1#x", "https://h.example/a"), ("git+ssh://git@github.com/a/b.git#" + "a" * 40, "git+ssh://github.com/a/b.git@" + "a" * 40),
    ("git@github.com:a/b.git", "git+ssh://github.com/a/b.git"), ("github:a/b", "git+https://github.com/a/b"), ("javascript://%0aalert(1)", ""),
    ("http://[bad", ""), ("../x", ""), ("https://h/a b\n<c>", "https://h/a%20b%3Cc%3E")])
def test_locations_carry_no_credentials(raw, clean):
    assert sbom.location(raw).lower() == clean.lower()


# ------------------------------------------------------------------ vulnerabilities and diff
ADVISORY = {"id": "GHSA-xxxx-yyyy-zzzz", "summary": "Bad thing", "database_specific": {"severity": "HIGH"}, "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
            "affected": [{"package": {"name": "a", "ecosystem": "npm"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}]}]}


def osv(monkeypatch, hits):
    monkeypatch.setattr(deps, "osv_lookup", lambda ds: {(d.ecosystem, d.name, d.version): hits[d.name] for d in ds if d.name in hits})


def run(capsys, *args):
    code = cli.main([str(a) for a in args])
    return code, capsys.readouterr()


def test_vulnerabilities_only_when_osv_was_asked(tmp_path, monkeypatch, capsys):
    build(tmp_path, NPM_V3)
    monkeypatch.setattr(deps, "_get_json", lambda *a, **k: pytest.fail("network used without --osv"))
    code, out = run(capsys, "sbom", tmp_path)
    doc = json.loads(out.out)
    assert code == 0 and "vulnerabilities" not in doc and {"name": "vibeaudit:osv-queried", "value": "false"} in doc["metadata"]["properties"]

    osv(monkeypatch, {"a": [ADVISORY]})
    code, out = run(capsys, "sbom", tmp_path, "--osv")
    doc = json.loads(out.out)
    assert code == 0 and [e.message for e in CDX.iter_errors(doc)] == []
    v = doc["vulnerabilities"][0]
    assert v["id"] == ADVISORY["id"] and v["affects"][0]["ref"] == "pkg:npm/a@1.2.0" and v["analysis"]["state"] == "in_triage"
    assert v["ratings"][1] == {"severity": "high", "method": "CVSSv31", "vector": ADVISORY["severity"][0]["score"]} and "1.3.0" in v["recommendation"]
    code, out = run(capsys, "sbom", tmp_path, "--osv", "--format", "spdx")
    doc = json.loads(out.out)
    assert [e.message for e in SPDX.iter_errors(doc)] == [] and "advisory" in json.dumps(doc)


def test_a_failed_osv_lookup_is_said(tmp_path, monkeypatch, capsys):
    def fail(ds):
        raise ConnectionError("OSV query failed")
    build(tmp_path, NPM_V3)
    monkeypatch.setattr(deps, "osv_lookup", fail)
    code, out = run(capsys, "sbom", tmp_path, "--osv")
    assert code == 2 and "without vulnerabilities" in out.err and "vulnerabilities" not in json.loads(out.out)


@pytest.mark.parametrize("fmt", ["cyclonedx", "spdx"])
def test_diff(tmp_path, monkeypatch, capsys, fmt):
    osv(monkeypatch, {"c": [ADVISORY]})

    def make(name, packages):
        build(tmp_path / name / "app", {"package.json": {"name": "app"}, "package-lock.json": {"packages": {
            f"node_modules/{n}": {"version": v, "license": lic} for n, (v, lic) in packages.items()}}})
        assert cli.main(["sbom", str(tmp_path / name / "app"), "--osv", "--format", fmt, "-o", str(tmp_path / name / "bom.json")]) == 0
        return tmp_path / name / "bom.json"

    old = make("old", {"a": ("1.0.0", "MIT"), "b": ("1.0.0", "MIT"), "gone": ("1.0.0", "MIT")})
    new = make("new", {"a": ("2.0.0", "MIT"), "b": ("1.0.0", "Custom licence"), "c": ("1.0.0", "ISC")})
    capsys.readouterr()
    code, out = run(capsys, "sbom", "diff", old, new, "--format", "json")
    assert code == 1 and json.loads(out.out) == {
        "added": [{"package": "pkg:npm/c", "versions": ["1.0.0"]}], "removed": [{"package": "pkg:npm/gone", "versions": ["1.0.0"]}],
        "changed": [{"package": "pkg:npm/a", "old": ["1.0.0"], "new": ["2.0.0"]}],
        "licences": [{"package": "pkg:npm/b", "old": ["MIT"], "new": ["Custom licence"]}], "vulnerabilities_compared": True,
        "new_vulnerabilities": [{"id": ADVISORY["id"], "package": "pkg:npm/c"}], "fixed_vulnerabilities": []}
    assert run(capsys, "sbom", "diff", old, old)[0] == 0
    assert run(capsys, "sbom", "diff", old, new, "--fail-on", "none")[0] == 0
    assert run(capsys, "sbom", "diff", new, old, "--fail-on", "vulnerability")[0] == 0
    assert run(capsys, "sbom", "diff", old, new, "--fail-on", "vulnerability")[0] == 1
    assert "new vulnerability: GHSA-xxxx-yyyy-zzzz in pkg:npm/c" in run(capsys, "sbom", "diff", old, new)[1].out


def test_diff_refuses_what_it_cannot_check(tmp_path, capsys):
    build(tmp_path / "app", NPM_V3)
    bom = tmp_path / "bom.json"
    assert cli.main(["sbom", str(tmp_path / "app"), "-o", str(bom)]) == 0
    code, out = run(capsys, "sbom", "diff", bom, bom, "--fail-on", "vulnerability")
    assert code == 2 and "not done" in out.err
    assert "not compared" in run(capsys, "sbom", "diff", bom, bom)[1].out
    for bad in ("{}", "[", "[1]", '{"bomFormat": "CycloneDX", "components": [1, {"components": 3}], "metadata": []}'):
        (tmp_path / "bad.json").write_text(bad)
        assert run(capsys, "sbom", "diff", bom, tmp_path / "bad.json")[0] in (1, 2)
    assert run(capsys, "sbom", "diff", bom, tmp_path / "missing.json")[0] == 2


def test_aibom_is_valid_and_repeatable(tmp_path):
    from vibeaudit import aibom
    from vibeaudit.scanner import Options, scan

    (tmp_path / "app.py").write_text("import openai\nopenai.chat.completions.create(model='gpt-4o', messages=[])\n")
    (tmp_path / ".mcp.json").write_text('{"mcpServers": {"docs": {"command": "npx", "args": ["docs@1.0.0"]}}}')
    res = scan(str(tmp_path), Options(offline=True, external="none"))
    assert [e.message for e in CDX.iter_errors(json.loads(aibom.render(res)))] == [] and aibom.render(res) == aibom.render(res)


def test_every_parser_has_a_case():
    covered = {rel for files, _w, _e in CASES.values() for rel in files}
    assert set(lockfiles.PARSERS) - covered == {"npm-shrinkwrap.json"}  # the same format as package-lock.json


GRADLE_CATALOG = """[versions]
spring = "6.1.0"
guava = { strictly = "33.0.0-jre" }
junit = { require = "5.10.2" }
slf4j = { prefer = "2.0.12" }
rangeVer = { strictly = "[1.0, 2.0[" }
springBoot = "3.2.1"

[libraries]
guava-short = "com.google.guava:guava:33.0.0-jre"
bom-managed = "org.slf4j:slf4j-ext"
spring-web = { module = "org.springframework:spring-web", version.ref = "spring" }
commons = { module = "org.apache.commons:commons-lang3", version = "3.14.0" }
log4j = { module = "org.apache.logging.log4j:log4j-core", version = { strictly = "2.23.1" } }
junit = { group = "org.junit.jupiter", name = "junit-jupiter", version.ref = "junit" }
slf4j = { group = "org.slf4j", name = "slf4j-api", version.ref = "slf4j" }
ranged = { group = "com.example", name = "ranged", version.ref = "rangeVer" }
missing-ref = { module = "com.example:broken", version.ref = "doesNotExist" }

[libraries.netty]
module = "io.netty:netty-all"
version = { require = "4.1.108.Final" }

[plugins]
kotlin = "org.jetbrains.kotlin.jvm:1.9.22"
spring-boot = { id = "org.springframework.boot", version.ref = "springBoot" }
shadow = { id = "com.github.johnrengelman.shadow", version = "8.1.1" }
unpinned-plugin = { id = "com.example.plugin", version.ref = "missingPluginVer" }
"""


def test_gradle_version_catalog_sbom_and_deps(tmp_path):
    inv = build(tmp_path, {
        "gradle/libs.versions.toml": GRADLE_CATALOG,
        "gradle/extra.versions.toml": '[libraries]\nokhttp = "com.squareup.okhttp3:okhttp:4.12.0"\n',
    })
    cdx, spdx = check(inv)
    by_purl = {c["purl"]: c for c in cdx["components"]}

    expected_resolved = {
        "pkg:maven/com.google.guava/guava@33.0.0-jre": ("com.google.guava", "guava", "33.0.0-jre"),
        "pkg:maven/org.springframework/spring-web@6.1.0": ("org.springframework", "spring-web", "6.1.0"),
        "pkg:maven/org.apache.commons/commons-lang3@3.14.0": ("org.apache.commons", "commons-lang3", "3.14.0"),
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.23.1": ("org.apache.logging.log4j", "log4j-core", "2.23.1"),
        "pkg:maven/org.junit.jupiter/junit-jupiter@5.10.2": ("org.junit.jupiter", "junit-jupiter", "5.10.2"),
        "pkg:maven/org.slf4j/slf4j-api@2.0.12": ("org.slf4j", "slf4j-api", "2.0.12"),
        "pkg:maven/io.netty/netty-all@4.1.108.Final": ("io.netty", "netty-all", "4.1.108.Final"),
        "pkg:maven/org.jetbrains.kotlin.jvm/org.jetbrains.kotlin.jvm.gradle.plugin@1.9.22": (
            "org.jetbrains.kotlin.jvm", "org.jetbrains.kotlin.jvm.gradle.plugin", "1.9.22"),
        "pkg:maven/org.springframework.boot/org.springframework.boot.gradle.plugin@3.2.1": (
            "org.springframework.boot", "org.springframework.boot.gradle.plugin", "3.2.1"),
        "pkg:maven/com.github.johnrengelman.shadow/com.github.johnrengelman.shadow.gradle.plugin@8.1.1": (
            "com.github.johnrengelman.shadow", "com.github.johnrengelman.shadow.gradle.plugin", "8.1.1"),
        "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0": ("com.squareup.okhttp3", "okhttp", "4.12.0"),
    }
    for pid, (grp, nm, ver) in expected_resolved.items():
        c = by_purl[pid]
        assert (c["group"], c["name"], c["version"]) == (grp, nm, ver)
        assert {"name": "vibeaudit:unresolved", "value": "true"} not in c["properties"]

    # Unresolved entries: no version guessed, marked unresolved with requested constraint where present
    for pid, want_req in (
        ("pkg:maven/org.slf4j/slf4j-ext", []),
        ("pkg:maven/com.example/ranged", ["[1.0, 2.0["]),
        ("pkg:maven/com.example/broken", ["version.ref=doesNotExist"]),
        ("pkg:maven/com.example.plugin/com.example.plugin.gradle.plugin", ["version.ref=missingPluginVer"]),
    ):
        c = by_purl[pid]
        assert "version" not in c
        assert {"name": "vibeaudit:unresolved", "value": "true"} in c["properties"]
        reqs = [p["value"] for p in c["properties"] if p["name"] == "vibeaudit:requested"]
        assert reqs == want_req

    # Exact line numbers: aliases shared with [versions] (junit, slf4j) point to [libraries], not [versions]
    junit_occ = by_purl["pkg:maven/org.junit.jupiter/junit-jupiter@5.10.2"]["evidence"]["occurrences"]
    assert junit_occ == [{"location": "gradle/libs.versions.toml", "line": 15}]
    slf4j_occ = by_purl["pkg:maven/org.slf4j/slf4j-api@2.0.12"]["evidence"]["occurrences"]
    assert slf4j_occ == [{"location": "gradle/libs.versions.toml", "line": 16}]
    netty_occ = by_purl["pkg:maven/io.netty/netty-all@4.1.108.Final"]["evidence"]["occurrences"]
    assert netty_occ == [{"location": "gradle/libs.versions.toml", "line": 20}]
    kotlin_occ = by_purl["pkg:maven/org.jetbrains.kotlin.jvm/org.jetbrains.kotlin.jvm.gradle.plugin@1.9.22"]["evidence"]["occurrences"]
    assert kotlin_occ == [{"location": "gradle/libs.versions.toml", "line": 25}]

    # SPDX 2.3 contains both resolved and unresolved packages with purls and sourceInfo
    spdx_by_name = {p["name"]: p for p in spdx["packages"]}
    assert spdx_by_name["org.springframework:spring-web"]["versionInfo"] == "6.1.0"
    assert "gradle/libs.versions.toml:12" in spdx_by_name["org.springframework:spring-web"]["sourceInfo"]
    assert "versionInfo" not in spdx_by_name["com.example:broken"]
    assert "version.ref=doesNotExist" in spdx_by_name["com.example:broken"]["comment"]

    # deps.collect picks up Maven deps with exact versions for OSV vulnerability checks (and None for unresolved)
    collected = {d.name: (d.ecosystem, d.version, d.file, d.line) for d in deps.collect(Project(tmp_path))}
    assert collected["org.springframework:spring-web"] == ("Maven", "6.1.0", "gradle/libs.versions.toml", 12)
    assert collected["com.example:broken"] == ("Maven", None, "gradle/libs.versions.toml", 18)
    assert collected["com.squareup.okhttp3:okhttp"] == ("Maven", "4.12.0", "gradle/extra.versions.toml", 2)


def test_gradle_version_catalog_resolves_against_root_lockfile_and_diffs(tmp_path, capsys):
    # A BOM-managed / dynamic catalog entry resolves against root gradle.lockfile
    inv = build(tmp_path / "locked", {
        "gradle/libs.versions.toml": '[libraries]\nguava = "com.google.guava:guava:33.+"\n',
        "gradle.lockfile": "com.google.guava:guava:33.1.0-jre=runtimeClasspath\n",
    })
    assert "pkg:maven/com.google.guava/guava@33.1.0-jre" in inv.components
    assert inv.components["pkg:maven/com.google.guava/guava@33.1.0-jre"].direct is True

    # sbom diff detects version changes, additions and removals across Gradle version catalogs
    for name, body in (
        ("old", '[versions]\nspring = "6.1.0"\n[libraries]\nspring = { module = "org.springframework:spring-web", version.ref = "spring" }\nold-lib = "g:gone:1.0.0"\n'),
        ("new", '[versions]\nspring = "6.1.5"\n[libraries]\nspring = { module = "org.springframework:spring-web", version.ref = "spring" }\nnew-lib = "g:added:2.0.0"\n'),
    ):
        build(tmp_path / name, {"gradle/libs.versions.toml": body})
        assert cli.main(["sbom", str(tmp_path / name), "-o", str(tmp_path / f"{name}.cdx.json")]) == 0
    capsys.readouterr()
    code, out = run(capsys, "sbom", "diff", tmp_path / "old.cdx.json", tmp_path / "new.cdx.json", "--format", "json")
    assert code == 1
    d = json.loads(out.out)
    assert d["added"] == [{"package": "pkg:maven/g/added", "versions": ["2.0.0"]}]
    assert d["removed"] == [{"package": "pkg:maven/g/gone", "versions": ["1.0.0"]}]
    assert d["changed"] == [{"package": "pkg:maven/org.springframework/spring-web", "old": ["6.1.0"], "new": ["6.1.5"]}]
