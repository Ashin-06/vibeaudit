"""Guards that look right but let the attack through: a prefix-only path confinement check (BE006) and a URL
allowlist regex that does not end the host (BE005). Each case pairs the flawed guard with its fixed form."""
from vibeaudit.scanner import Options, scan


def found(root, files, rule):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    res = scan(str(root), Options(offline=True, external="none", include_preview=True, min_severity="low"))
    return sorted((f.file, f.line) for f in res.findings if f.rule_id == rule)


def test_php_realpath_prefix_without_separator(tmp_path):
    # the shape of kirby Dir::realpath: substr($realpath, 0, strlen($parent)) !== $parent
    src = ("<?php\nfunction inside($dir, $in) {\n    $realpath = realpath($dir);\n    $parent = realpath($in);\n"
           "    if (substr($realpath, 0, strlen($parent)) !== $parent) { throw new Exception('no'); }\n"
           "    return $realpath;\n}\n"
           "function inside_fixed($dir, $in) {\n    $realpath = realpath($dir);\n"
           "    $parent = rtrim(realpath($in), '/') . '/';\n"
           "    if (str_starts_with($realpath, $parent) === false) { throw new Exception('no'); }\n}\n")
    assert found(tmp_path, {"Dir.php": src}, "BE006") == [("Dir.php", 5)]


def test_python_js_go_prefix_checks(tmp_path):
    files = {
        "a.py": ("import os\n\ndef safe(base, name):\n    p = os.path.realpath(os.path.join(base, name))\n"
                 "    if not p.startswith(os.path.realpath(base)):\n        raise ValueError(name)\n"
                 "    root = os.path.realpath(base)\n    if not p.startswith(root + os.sep):\n        raise ValueError(name)\n"
                 "    if name.startswith('.'):\n        raise ValueError(name)\n    return p\n"),
        "b.js": ("const path = require('path');\nfunction safe(root, name) {\n  const full = path.resolve(root, name);\n"
                 "  if (!full.startsWith(root)) throw new Error('x');\n"
                 "  if (!full.startsWith(root + path.sep)) throw new Error('x');\n  return full;\n}\n"),
        "c.go": ("package fs\n\nimport (\n\t\"path/filepath\"\n\t\"strings\"\n)\n\nfunc Safe(base, name string) bool {\n"
                 "\tabs, _ := filepath.Abs(filepath.Join(base, name))\n\tok := strings.HasPrefix(abs, base)\n"
                 "\tok2 := strings.HasPrefix(abs, base+string(filepath.Separator))\n\treturn ok && ok2\n}\n"),
    }
    assert found(tmp_path, files, "BE006") == [("a.py", 5), ("b.js", 4), ("c.go", 10)]


def test_url_allowlist_regex_without_host_end(tmp_path):
    # the shape of ckan-mcp-server: /^https?:\/\/(www\.)?dati\.gov\.it/i accepts dati.gov.it.attacker.net
    files = {
        "q.ts": ("const ALLOWED = [\n  /^https?:\\/\\/(www\\.)?dati\\.gov\\.it/i\n];\n"
                 "const FIXED = [\n  /^https?:\\/\\/(www\\.)?dati\\.gov\\.it(\\/|$)/i\n];\n"
                 "export const ok = (u: string) => ALLOWED.some(r => r.test(u)) && FIXED.some(r => r.test(u));\n"),
        "u.py": ("import re\n\nALLOW = re.compile(r\"^https?://api\\.example\\.com\")\n"
                 "FIXED = re.compile(r\"^https?://api\\.example\\.com(?:[:/?#]|$)\")\n"),
    }
    assert found(tmp_path, files, "BE005") == [("q.ts", 2), ("u.py", 3)]


def test_symfony_data_transformer_value_is_form_input(tmp_path):
    # the shape of koillection UrlToImageTransformer: reverseTransform($url) fetches the submitted URL
    src = ("<?php\nnamespace App\\Form;\nuse Symfony\\Component\\Form\\DataTransformerInterface;\n"
           "class UrlToImage implements DataTransformerInterface {\n"
           "    public function transform($value): mixed { return $this->client->request('GET', $value); }\n"
           "    public function reverseTransform($url): mixed {\n"
           "        $response = $this->client->request('GET', $url, ['timeout' => 2.5]);\n"
           "        return $response->getContent();\n    }\n}\n")
    assert found(tmp_path, {"src/Form/UrlToImage.php": src}, "BE005") == [("src/Form/UrlToImage.php", 7)]


def test_tenant_ids_compared_without_a_null_check(tmp_path):
    # the shape of wger GHSA-c72h-82w6-rqfp: two users with no gym (None == None) pass the gym check
    src = ("from django.http import HttpResponseForbidden\n\n\nclass NoteList:\n"
           "    def dispatch(self, request, *args, **kwargs):\n        user = User.objects.get(pk=self.kwargs['user_pk'])\n"
           "        if user.userprofile.gym_id != request.user.userprofile.gym_id:\n            return HttpResponseForbidden()\n"
           "        return super().dispatch(request, *args, **kwargs)\n")
    fixed = src.replace("        if user.userprofile.gym_id !=",
                        "        if request.user.userprofile.gym_id is None:\n            return HttpResponseForbidden()\n"
                        "        if user.userprofile.gym_id !=")
    assert found(tmp_path, {"views.py": src, "fixed/views.py": fixed}, "AUTH016") == [("views.py", 7)]


def test_prefix_patterns_are_linear_on_hostile_input():
    # the per-language patterns live in a dict, which tests/test_redos.py does not collect
    import time

    from vibeaudit.guardscan import PREFIX
    for pattern in PREFIX.values():
        for text in ("$" * 20000, "a." * 10000, "(" * 20000, "x.startsWith(" * 2000, "a" * 20000):
            start = time.perf_counter()
            list(pattern.finditer(text))
            assert time.perf_counter() - start < 1.5, (pattern.pattern[:40], text[:20])
