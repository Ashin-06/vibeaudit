"""Precision fixes for BE002 (commands), BE003 (eval), BE004 (deserialization), BE008 (redirects) and BE022
(Cypher / KQL): each false positive found on the tuned benchmark split has a safe case here, next to a real
vulnerable case of the same shape that must still be reported. Lines marked `# hit` must be reported, no others."""
from pathlib import Path

from test_lang_precision_fixes import _scan

FLASK = """from flask import Flask, request, redirect, url_for
app = Flask(__name__)
"""


def _check(tmp_path: Path, files: dict, rule: str) -> None:
    res = _scan(tmp_path, files)
    want = sorted((n, i) for n, t in files.items() for i, ln in enumerate(t.split("\n"), 1) if "# hit" in ln or "// hit" in ln)
    assert sorted((f.file, f.line) for f in res.findings if f.rule_id == rule) == want


# ------------------------------------------------------------------ BE002
def test_be002_aliases_and_imported_helpers_are_followed(tmp_path: Path):
    _check(tmp_path, {"app.py": """import subprocess as sp
from os import system
from subprocess import check_output
""" + FLASK + """run = sp.run
@app.get('/a')
def a():
    sp.call(request.args['c'], shell=True)  # hit
    system('ping ' + request.args['h'])  # hit
    check_output(request.args['c'], shell=True)  # hit
    run(request.args['c'], shell=True)  # hit
    return 'x'
"""}, "BE002")


def test_be002_argv_without_shell_is_safe_but_sh_c_is_not(tmp_path: Path):
    _check(tmp_path, {"app.py": "import asyncio, subprocess, shlex\n" + FLASK + """
@app.get('/a')
def a():
    subprocess.run(['git', 'log', request.args['ref']])
    argv = ['ls', request.args['d']]
    subprocess.run(argv)
    subprocess.run('ls ' + shlex.quote(request.args['d']), shell=True)
    subprocess.run(['sh', '-c', 'ls ' + request.args['d']])  # hit
    subprocess.run(['/bin/bash', '-lc', request.args['d']])  # hit
    subprocess.run([shlex.quote(request.args['p']), '-v'])  # hit
    asyncio.run(main(request.args['d']))
    return 'x'
"""}, "BE002")


def test_be002_developer_cli_and_management_commands_are_not_reported(tmp_path: Path):
    _check(tmp_path, {
        # microblog app/cli.py: a Flask CLI command formats in the developer's own argument
        "app/cli.py": """import os, click

def register(app):
    @app.cli.command()
    @click.argument('lang')
    def init(lang):
        os.system('pybabel init -l ' + lang)
""",
        # djangoproject.com: a management command interpolates a checkout path from settings
        "docs/management/commands/update_docs.py": """import subprocess

def build(trans_dir):
    subprocess.check_call('cd %s && make' % trans_dir, shell=True)
""",
        # a library helper of the same shape is still reported: anything may call it
        "lib/tasks.py": """import os

def build(target):
    os.system('make ' + target)  # hit
""",
    }, "BE002")


# ------------------------------------------------------------------ BE003
def test_be003_own_source_files_and_generated_code_are_trusted(tmp_path: Path):
    _check(tmp_path, {"app.py": "import ast, builtins\n" + FLASK + """
def from_pyfile(filename, d):  # flask Config.from_pyfile / the PYTHONSTARTUP file of `flask shell`
    with open(filename, 'rb') as f:
        exec(compile(f.read(), filename, 'exec'), d)

def build(nodes):  # werkzeug routing compiles a module it built with the ast module
    module = ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[]))
    code = compile(module, '<routing>', 'exec')
    exec(code, {})

@app.get('/calc')
def calc():
    return str(builtins.eval(request.args['e']))  # hit

def run_plugin(text):
    e = eval
    return e(text)  # hit
"""}, "BE003")


# ------------------------------------------------------------------ BE004
def test_be004_own_store_and_one_off_scripts_vs_aliased_request_data(tmp_path: Path):
    _check(tmp_path, {
        # wsgidav: lock records the server pickled into its own Redis, and its own shelve file
        "locks.py": """import pickle, shelve

class Store:
    def get(self, token):
        lock = self._redis.get('lock:' + token)
        return pickle.loads(lock)

    def open(self):
        self._dict = shelve.open(self._storage_path)
""",
        # opengpts tools/redis_to_postgres/migrate_data.py: a one-off migration
        "tools/migrate_data.py": """import pickle

def load(m):
    return {k: pickle.loads(v) for k, v in m.items()}
""",
        "api.py": "from pickle import loads as unpickle\nimport base64\n" + FLASK + """
@app.post('/s')
def s():
    return str(unpickle(base64.b64decode(request.data)))  # hit
""",
        "cache.py": """import pickle

def restore(blob):
    return pickle.loads(blob)  # hit: data of unknown origin
""",
    }, "BE004")


# ------------------------------------------------------------------ BE008
def test_be008_vetted_redirects_are_safe_and_bypassable_checks_are_not(tmp_path: Path):
    _check(tmp_path, {"app.py": """from urllib.parse import urlparse
from django.utils.http import url_has_allowed_host_and_scheme
""" + FLASK + """
@app.get('/a')
def a():
    nxt = request.args['next']
    if url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.host}):
        return redirect(nxt)
    return redirect('/')

@app.get('/b')
def b():
    nxt = request.args['next']
    if urlparse(nxt).netloc != request.host:
        nxt = url_for('index')
    return redirect(nxt)

@app.get('/c')
def c():
    nxt = request.args['next']
    if urlparse(nxt).netloc not in ALLOWED_HOSTS:
        return redirect('/')
    return redirect(nxt)

@app.get('/d')
def d():
    nxt = request.args['next']
    if nxt.startswith('/'):
        return redirect(nxt)  # hit: //evil.com
    return redirect('/')

@app.get('/e')
def e():
    nxt = request.args['next']
    if urlparse(nxt).netloc.endswith('example.com'):
        return redirect(nxt)  # hit: evilexample.com
    return redirect('/')

@app.get('/f')
def f():
    nxt = request.args['next']
    if 'example.com' in nxt:
        return redirect(nxt)  # hit: evil.com/?example.com
    return redirect('/')

@app.get('/g')
def g():
    nxt = request.args['next']
    if not urlparse(nxt).netloc:
        return redirect(nxt)  # hit: /\\evil.com has no netloc
    return redirect('/')
"""}, "BE008")


# ------------------------------------------------------------------ BE022
def test_be022_parameterised_cypher_with_formatted_names_is_safe(tmp_path: Path):
    _check(tmp_path, {"graph.py": """from flask import Flask, request
app = Flask(__name__)

def write(sess, el, rel_type, rows):  # flexible-graphrag: names formatted in, every value a $param
    q = (f'MATCH (h:{el} {{id: $from_id}})'
         f' MERGE (h)-[r:`{rel_type}`]->(t)')
    for r in rows:
        sess.run(q, from_id=r['from_id'])

def delete(graph, prop, rid):
    graph.query(f'MATCH (n) WHERE n.{prop} = $rid DETACH DELETE n', params={'rid': rid})

def sample(graph, label):
    return graph.query(f'MATCH (n:`{label}`) RETURN n LIMIT 25')

def by_name(graph, name):
    return graph.query(f"MATCH (n) WHERE n.name = '{name}' RETURN n")  # hit

@app.get('/n')
def n(session):
    session.run(f"MATCH (n:{request.args['label']}) WHERE n.id = $id RETURN n", id=1)  # hit
    return 'x'
"""}, "BE022")


def test_be022_js_parameterised_cypher_is_safe(tmp_path: Path):
    _check(tmp_path, {"graph.js": """async function write(session, label, id) {
  await session.run(`MATCH (n:${label}) WHERE n.id = $id RETURN n`, { id });
}
async function byName(session, name) {
  await session.run(`MATCH (n) WHERE n.name = '${name}' RETURN n`);  // hit
}
"""}, "BE022")


def test_be003_compiled_code_object_parameter_is_not_reported(tmp_path: Path):
    # werkzeug's debugger console: runcode() receives a code object compiled from the developer's input
    _check(tmp_path, {"console.py": """from types import CodeType

class Console:
    def runcode(self, code: CodeType) -> None:
        exec(code, self.locals)
"""}, "BE003")


def test_be002_js_build_and_bin_scripts_are_not_reported(tmp_path: Path):
    _check(tmp_path, {
        "Gruntfile.js": "const { exec } = require('child_process');\nfunction reset(env) {\n  exec('NODE_ENV=' + env + ' node db-reset.js');\n}\n",
        "bin/create.js": "const { execSync } = require('child_process');\nfunction run(cmd) {\n  execSync(cmd);\n}\n",
        "lib/run.js": "const { execSync } = require('child_process');\nfunction run(cmd) {\n  execSync(cmd);  // hit\n}\n",
    }, "BE002")


def test_be008_server_action_argument_is_not_a_link_source(tmp_path: Path):
    # nextjs-subscription-payments utils/auth-helpers/server.ts
    _check(tmp_path, {"utils/auth/server.ts": """'use server';
import { redirect } from 'next/navigation';

export async function redirectToPath(path: string) {
  return redirect(path);
}

export async function signIn(formData: FormData) {
  return redirect(String(formData.get('next')));  // hit
}
"""}, "BE008")


def test_be002_php_console_commands_and_cli_scripts_are_not_reported(tmp_path: Path):
    _check(tmp_path, {
        # snipe-it app/Console/Commands/Version.php and upgrade.php (reads $argv)
        "app/Console/Commands/Build.php": "<?php\nclass Build {\n    public function handle() {\n"
                                          "        $npmScript = $this->option('script');\n        passthru($npmScript, $exitCode);\n    }\n}\n",
        "upgrade.php": "<?php\n$branch = $argv[1];\n$out = shell_exec('git checkout '.$branch);\n",
        "app/Http/Controllers/GitController.php": "<?php\nclass GitController {\n    public function run($branch) {\n"
                                                  "        return shell_exec('git checkout '.$branch);  // hit\n    }\n}\n",
    }, "BE002")


def test_be008_php_same_origin_targets_are_safe(tmp_path: Path):
    _check(tmp_path, {"app/Http/Controllers/GoController.php": """<?php
class GoController extends Controller {
    public function itunes(Request $request, ITunesService $iTunesService) {
        $url = $iTunesService->getTrackUrl($request->q);
        return redirect($url);
    }
    public function bulk(Request $request) {
        $redirect = $request->input('redirect_option') === 'bulk' ? route('bulk.show') : route('index');
        return redirect()->to($redirect);
    }
    public function page(Request $request) {
        $url = $this->generateUrl('shelf', ['page' => 1]);
        return $this->redirect($url . '/' . $request->query->get('n'));
    }
    public function https() {
        $redirect_url = "https://" . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'];
        header("Location: $redirect_url");
    }
    public function signature(Request $request) {
        return redirect()->away(Storage::disk('s3')->temporaryUrl($request->input('f'), now()->addMinutes(5)));
    }
    public function next(Request $request) {
        $next = $request->input('next');
        return redirect($next);  // hit
    }
    public function back(Request $request) {
        $to = $request->input('back') ?? route('index');
        return redirect($to);  // hit
    }
}
"""}, "BE008")


def test_be022_extracted_entity_types_stay_reported_even_with_params(tmp_path: Path):
    # flexible-graphrag memgraph / arcadedb adapters: LLM-extracted node types go into backticks unescaped
    _check(tmp_path, {"adapter.py": """def add(graph, graph_documents):
    for document in graph_documents:
        for node in document.nodes:
            graph.query(f"MERGE (n:`{node.type}` {{id: $id}})", params={"id": node.id})  # hit
    stamps = []
    for n in graph_documents[0].nodes:
        stamps.append((n.type, n.id))
    for vtype, vid in stamps:
        graph.query(f"MATCH (n:`{vtype}` {{id: $id}}) SET n.seen = true", {"id": vid})  # hit
    for node in graph_documents[0].nodes:
        label = safe_label(node.type)
        graph.query(f"MERGE (n:`{label}` {{id: $id}})", params={"id": node.id})
"""}, "BE022")
