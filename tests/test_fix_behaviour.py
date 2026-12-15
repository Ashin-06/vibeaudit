"""Each deterministic fixer keeps the app working: a small app runs before and after its fix.

Every app prints `{"normal": ..., "risk": ...}`. `normal` is what its users see and must be identical; `risk` is the
flaw itself (no timeout, a forged token accepted, ...) and must change, so a fixer that does nothing fails too.
Third-party packages are small stand-ins written next to the app, outside the scanned folder, so nothing is installed
and nothing leaves the machine. Apps whose toolchain is missing are skipped."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, NamedTuple

import pytest

from vibeaudit import fix

JWT = '''
import base64, hashlib, hmac, json

def _b(x): return base64.urlsafe_b64encode(x).rstrip(b"=").decode()
def _u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

class InvalidTokenError(Exception): pass

def encode(payload, key, algorithm="HS256"):
    body = _b(json.dumps({"alg": algorithm}).encode()) + "." + _b(json.dumps(payload).encode())
    return body + "." + ("" if algorithm == "none" else _b(hmac.new(key.encode(), body.encode(), hashlib.sha256).digest()))

def decode(token, key, algorithms=None):
    body, sig = token.rsplit(".", 1)
    alg = json.loads(_u(body.split(".")[0]))["alg"]
    if algorithms is not None and alg not in algorithms:
        raise InvalidTokenError(alg)
    if alg != "none" and sig != _b(hmac.new(key.encode(), body.encode(), hashlib.sha256).digest()):
        raise InvalidTokenError("signature")
    return json.loads(_u(body.split(".")[1]))
'''
JWT_APP = '''import json
import jwt


def read(token, key):
    return jwt.decode(token, key%s)


if __name__ == "__main__":
    good = jwt.encode({"sub": "ann"}, "k")
    try:
        forged = read(jwt.encode({"sub": "admin"}, "", "none"), "k")
    except jwt.InvalidTokenError:
        forged = "refused"
    print(json.dumps({"normal": read(good, "k"), "risk": forged}))
'''
REQUESTS = '''
seen = {}
class Response:
    status_code = 200
    def json(self): return {"user": "ann"}
def get(url, timeout=None, verify=True, **kw):
    seen.update(timeout=timeout, verify=verify)
    return Response()
'''
OPENAI = '''
import types
seen = {}
class OpenAI:
    reply = '{"a": 1}'
    def __init__(self):
        self.chat = types.SimpleNamespace(completions=self)
    def create(self, **kw):
        seen.update(kw)
        msg = types.SimpleNamespace(content=OpenAI.reply)
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])
'''
REDIS = '''
class Redis:
    def __init__(self): self.data, self.ttl = {}, {}
    def set(self, k, v, ex=None): self.data[k], self.ttl[k] = v, ex; return True
    def get(self, k): return self.data.get(k)
    def hset(self, k, f, v): self.data.setdefault(k, {})[f] = v; return 1
    def hget(self, k, f): return self.data[k][f]
    def expire(self, k, ex): self.ttl[k] = ex; return True
'''
FLASK = '''
class Flask:
    def __init__(self, name): self.views, self.debug = {}, None
    def route(self, path):
        def deco(fn): self.views[path] = fn; return fn
        return deco
    def run(self, debug=False, **kw): self.debug = debug
'''
OPENAI_JS = '''
class OpenAI {
  constructor() { this.chat = { completions: { create: async (o) => { OpenAI.seen = o; return { choices: [{ message: { content: OpenAI.reply } }] }; } } }; }
}
OpenAI.reply = '{"a": 1}';
module.exports = OpenAI;
'''
ASGI = '''

def get(origin):
    out = {}
    async def send(m):
        if m["type"] == "http.response.start":
            out["acao"] = {k.decode(): v.decode() for k, v in m["headers"]}.get("access-control-allow-origin")
            out["status"] = m["status"]
        else:
            out["body"] = out.get("body", "") + m.get("body", b"").decode()
    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "path": "/ping", "raw_path": b"/ping",
             "query_string": b"", "root_path": "", "scheme": "http", "headers": [(b"origin", origin.encode())],
             "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 80)}
    asyncio.run(app(scope, receive, send))
    return out


if __name__ == "__main__":
    print(json.dumps({"normal": get("https://app.example.com"), "risk": get("https://evil.example.net")["acao"]}))
'''


class App(NamedTuple):
    rule: str
    main: str  # the file the app starts from
    files: Dict[str, str]
    stubs: Dict[str, str] = {}  # noqa: RUF012
    needs: str = ""  # a Python package the app really uses


APPS = {
    "timeout-py": App("REL001", "app.py", {"app.py": '''import json
import requests


def user():
    return requests.get("https://api.example.com/me").json()


print(json.dumps({"normal": user(), "risk": requests.seen["timeout"]}))
'''}, {"requests.py": REQUESTS}),
    "tls-py": App("BE013", "app.py", {"app.py": '''import json
import requests


def user():
    return requests.get("https://api.example.com/me", verify=False, timeout=5).json()


print(json.dumps({"normal": user(), "risk": requests.seen["verify"]}))
'''}, {"requests.py": REQUESTS}),
    "tls-js": App("BE013", "app.js", {"app.js": '''const https = require("https");
const agent = new https.Agent({ keepAlive: true, rejectUnauthorized: false });
console.log(JSON.stringify({ normal: agent.keepAlive, risk: agent.options.rejectUnauthorized }));
'''}),
    "jwt-unpinned": App("AUTH011", "app.py", {"app.py": JWT_APP % ""}, {"jwt.py": JWT}),
    "jwt-none": App("BE016", "app.py", {"app.py": JWT_APP % ", algorithms=['HS256', 'none']"}, {"jwt.py": JWT}),
    "cors-py": App("BE012", "app.py", {"app.py": '''import asyncio
import json
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)


@app.get("/ping")
async def ping():
    return {"ok": True}
''' + ASGI}, needs="fastapi"),
    "cors-js": App("BE012", "app.js", {"app.js": '''const cors = require("cors");
const mw = cors({ origin: true, credentials: true });
const ask = (origin) => { const h = {}; mw({ headers: { origin } }, { setHeader: (k, v) => { h[k] = v; } }, () => {}); return h["Access-Control-Allow-Origin"] || null; };
console.log(JSON.stringify({ normal: ask("https://app.example.com"), risk: ask("https://evil.example.net") }));
'''}, {"node_modules/cors/index.js": '''module.exports = (o) => (req, res, next) => {
  const from = req.headers.origin;
  const ok = o.origin === true || o.origin === "*" || (Array.isArray(o.origin) && o.origin.includes(from));
  if (ok) res.setHeader("Access-Control-Allow-Origin", from);
  next();
};
'''}),
    "debug-run": App("BE011", "app.py", {"app.py": '''import json
from flask import Flask

app = Flask(__name__)


@app.route("/")
def home():
    return "hello"


if __name__ == "__main__":
    app.run(debug=True)
    print(json.dumps({"normal": app.views["/"](), "risk": app.debug}))
'''}, {"flask.py": FLASK}),
    "debug-setting": App("BE011", "settings.py", {"settings.py": '''import json

DEBUG = True
SITE = "shop"

print(json.dumps({"normal": SITE, "risk": DEBUG}))
'''}),
    "tokens-py": App("LLM003", "app.py", {"app.py": '''import json
import openai

client = openai.OpenAI()


def ask(q):
    r = client.chat.completions.create(model="gpt-5-mini", messages=[{"role": "user", "content": q}])
    return r.choices[0].message.content


print(json.dumps({"normal": ask("hi"), "risk": openai.seen.get("max_completion_tokens")}))
'''}, {"openai.py": OPENAI}),
    "tokens-js": App("LLM003", "app.js", {"package.json": '{"name": "a", "dependencies": {"openai": "^5.0.0"}}', "app.js": '''const OpenAI = require("openai");
const client = new OpenAI();
async function ask(q) {
  const r = await client.chat.completions.create({ model: "gpt-5-mini", messages: [{ role: "user", content: q }] });
  return r.choices[0].message.content;
}
ask("hi").then((a) => console.log(JSON.stringify({ normal: a, risk: OpenAI.seen.max_completion_tokens || null })));
'''}, {"node_modules/openai/index.js": OPENAI_JS}),
    "json-py": App("LLM011", "app.py", {"app.py": '''import json
import openai

client = openai.OpenAI()


def plan(q):
    r = client.chat.completions.create(model="gpt-5-mini", max_completion_tokens=99, messages=[{"role": "user", "content": q}])
    data = json.loads(r.choices[0].message.content)
    return data


good = plan("hi")
openai.OpenAI.reply = "Sure! Here is"
try:
    bad = plan("hi")
except ValueError:
    bad = "crash"
print(json.dumps({"normal": good, "risk": bad}))
'''}, {"openai.py": OPENAI}),
    "json-js": App("LLM011", "app.js", {"package.json": '{"name": "a", "dependencies": {"openai": "^5.0.0"}}', "app.js": '''const OpenAI = require("openai");
const client = new OpenAI();
async function plan(q) {
  const r = await client.chat.completions.create({ model: "gpt-5-mini", max_completion_tokens: 99, messages: [{ role: "user", content: q }] });
  const data = JSON.parse(r.choices[0].message.content);
  return data;
}
(async () => {
  const good = await plan("hi");
  OpenAI.reply = "Sure! Here is";
  const bad = await plan("hi").catch(() => "crash");
  console.log(JSON.stringify({ normal: good, risk: bad }));
})();
'''}, {"node_modules/openai/index.js": OPENAI_JS}),
    "money-sql": App("DATA004", "app.py", {"schema.sql": "CREATE TABLE orders (\n  id integer PRIMARY KEY,\n  total_amount real NOT NULL\n);\n",
                                              "app.py": '''import json
import sqlite3
from pathlib import Path

db = sqlite3.connect(":memory:")
db.executescript((Path(__file__).parent / "schema.sql").read_text())
db.execute("INSERT INTO orders (total_amount) VALUES (?)", (19.99,))
kind = [c[2] for c in db.execute("PRAGMA table_info(orders)") if c[1] == "total_amount"]
print(json.dumps({"normal": db.execute("SELECT total_amount FROM orders").fetchone(), "risk": kind}))
'''}),
    "money-sqlalchemy": App("DATA004", "app.py", {"app.py": '''import json
import warnings
from sqlalchemy import Column, Float, Integer, create_engine
from sqlalchemy.orm import Session, declarative_base

warnings.simplefilter("ignore")
Base = declarative_base()


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    price = Column(Float, nullable=False)


engine = create_engine("sqlite://")
Base.metadata.create_all(engine)
with Session(engine) as s:
    s.add_all([Order(price=0.1), Order(price=0.2)])
    s.commit()
    got = [o.price for o in s.query(Order).order_by(Order.id)]
print(json.dumps({"normal": [f"{p:.2f}" for p in got], "risk": str(sum(got))}))
'''}, needs="sqlalchemy"),
    "redis-set": App("DATA013", "app.py", {"app.py": '''import json
import redis

r = redis.Redis()


def remember(user_id, value):
    r.set(f"session:{user_id}", value)


remember(7, "v")
print(json.dumps({"normal": r.get("session:7"), "risk": r.ttl.get("session:7")}))
'''}, {"redis.py": REDIS}),
    "redis-hset": App("DATA013", "app.py", {"app.py": '''import json
import redis

r = redis.Redis()


def remember(user_id, value):
    r.hset(f"session:{user_id}", "v", value)


remember(7, "v")
print(json.dumps({"normal": r.hget("session:7", "v"), "risk": r.ttl.get("session:7")}))
'''}, {"redis.py": REDIS}),
    "redis-js": App("DATA013", "app.js", {"package.json": '{"name": "a", "dependencies": {"redis": "^4.0.0"}}', "app.js": '''const { createClient } = require("redis");
const client = createClient();
async function remember(userId, value) {
  await client.set(`session:${userId}`, value);
}
remember(7, "v").then(async () => console.log(JSON.stringify({ normal: await client.get("session:7"), risk: client.ttls["session:7"] || null })));
'''}, {"node_modules/redis/index.js": '''exports.createClient = () => ({
  data: {}, ttls: {},
  async set(k, v, o) { this.data[k] = v; this.ttls[k] = o && o.EX; },
  async get(k) { return this.data[k]; },
});
'''}),
    "timeout-go": App("REL001", "main.go", {"go.mod": "module demo\n\ngo 1.20\n", "main.go": '''package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func fetch(u string) (string, error) {
	resp, err := http.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func main() {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "pong") }))
	time.Sleep(50 * time.Millisecond)
	body, err := fetch("http://" + ln.Addr().String())
	src, _ := os.ReadFile("main.go")
	fmt.Printf("{\\"normal\\": [%q, %t], \\"risk\\": %d}\\n", body, err == nil, len(src))
}
'''}),
    "body-close-go": App("GO002", "main.go", {"go.mod": "module demo\n\ngo 1.20\n", "main.go": '''package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

type body struct{ io.Reader }

var closed = false

func (b body) Close() error { closed = true; return nil }

type fake struct{}

func (fake) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: body{strings.NewReader("pong")}, Request: r}, nil
}

func status(u string) (int, error) {
	resp, err := http.Get(u)
	if err != nil {
		return 0, err
	}
	code := resp.StatusCode
	return code, nil
}

func main() {
	http.DefaultClient.Transport = fake{}
	code, err := status("http://api.example.com/")
	fmt.Printf("{\\"normal\\": [%d, %t], \\"risk\\": %t}\\n", code, err == nil, closed)
}
'''}),
    "timeout-java": App("REL001", "Main.java", {"Main.java": '''import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

public class Main {
    static HttpClient client() {
        return HttpClient.newHttpClient();
    }

    public static void main(String[] a) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/", x -> { x.sendResponseHeaders(200, 4); x.getResponseBody().write("pong".getBytes()); x.close(); });
        s.start();
        HttpClient c = client();
        URI u = URI.create("http://127.0.0.1:" + s.getAddress().getPort() + "/");
        String body = c.send(HttpRequest.newBuilder(u).build(), HttpResponse.BodyHandlers.ofString()).body();
        System.out.println("{\\"normal\\": \\"" + body + "\\", \\"risk\\": " + c.connectTimeout().isPresent() + "}");
        s.stop(0);
        System.exit(0);
    }
}
'''}),
    "timeout-rust": App("REL001", "main.rs", {"main.rs": '''#[path = "../reqwest.rs"]
mod reqwest;
use reqwest::Client;

fn client() -> Client {
    Client::new()
}

fn main() {
    let c = client();
    println!("{{\\"normal\\": \\"{}\\", \\"risk\\": {}}}", c.get("http://api.example.com/"), c.timeout.is_some());
}
'''}, {"reqwest.rs": '''#![allow(dead_code)]
use std::time::Duration;
pub struct Client { pub timeout: Option<Duration> }
pub struct Builder { timeout: Option<Duration> }
impl Client {
    pub fn new() -> Client { Client { timeout: None } }
    pub fn builder() -> Builder { Builder { timeout: None } }
    pub fn get(&self, _u: &str) -> &'static str { "pong" }
}
impl Builder {
    pub fn timeout(self, d: Duration) -> Builder { Builder { timeout: Some(d) } }
    pub fn build(self) -> Result<Client, String> { Ok(Client { timeout: self.timeout }) }
}
'''}),
    "dev-page-cs": App("CSHARP003", "Program.cs", {
        "App.csproj": '<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <OutputType>Exe</OutputType>\n    <TargetFramework>NET_TFM</TargetFramework>\n'
                      '    <ImplicitUsings>enable</ImplicitUsings>\n  </PropertyGroup>\n  <ItemGroup>\n    <Compile Include="../Fake.cs" />\n  </ItemGroup>\n</Project>\n',
        "Program.cs": '''var app = new WebApplication();
app.MapGet("/", "hello");
app.UseDeveloperExceptionPage();
Console.WriteLine("{\\"normal\\": \\"" + app.Get("/") + "\\", \\"risk\\": " + (app.DevPage ? "true" : "false") + "}");
'''}, {"Fake.cs": '''public class Env { public bool IsDevelopment() => false; }
public class WebApplication {
    readonly System.Collections.Generic.Dictionary<string, string> routes = new();
    public Env Environment = new();
    public bool DevPage;
    public void MapGet(string p, string body) => routes[p] = body;
    public void UseDeveloperExceptionPage() => DevPage = true;
    public string Get(string p) => routes[p];
}
'''}),
}


def command(app: App, root: Path) -> list:
    """How to run the app, or skip when its toolchain is not here."""
    ext = app.main.rsplit(".", 1)[1]
    tool = {"py": sys.executable, "js": "node", "go": "go", "java": "javac", "rs": "rustc", "cs": "dotnet"}[ext]
    exe = shutil.which(tool)
    if not exe:
        pytest.skip(f"{tool} is not installed")
    if ext == "java":
        if "javac 1." in subprocess.run([exe, "-version"], capture_output=True, text=True).stderr:
            pytest.skip("java.net.http needs JDK 11")
        subprocess.run([exe, "-d", str(root.parent / "out"), app.main], cwd=root, check=True, capture_output=True, timeout=300)
        return [str(Path(exe).resolve().with_name("java" + Path(exe).suffix.lower())), "-cp", str(root.parent / "out"), "Main"]
    if ext == "rs":
        out = str(root.parent / ("app-bin.exe" if os.name == "nt" else "app-bin"))
        subprocess.run([exe, "-o", out, app.main], cwd=root, check=True, capture_output=True, timeout=300)
        return [out]
    if ext == "cs":
        return [exe, "run", "--project", str(root / "App.csproj")]
    return [exe, "run", "."] if ext == "go" else [exe, app.main]


def run(app: App, root: Path) -> dict:
    env = {**os.environ, "PYTHONPATH": str(root.parent), "PYTHONDONTWRITEBYTECODE": "1", "CORS_ORIGINS": "https://app.example.com",
           "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GOWORK": "off", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1"}
    env.pop("DEBUG", None)
    p = subprocess.run(command(app, root), cwd=root, env=env, capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stdout + p.stderr
    return json.loads(p.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("name", sorted(APPS))
def test_the_app_behaves_the_same_after_its_fix(tmp_path, name):
    app = APPS[name]
    if app.needs:
        pytest.importorskip(app.needs)
    root = tmp_path / "app"
    for base, files in ((root, app.files), (tmp_path, app.stubs)):
        for rel, text in files.items():
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            if "NET_TFM" in text:
                sdk = shutil.which("dotnet") and subprocess.run(["dotnet", "--version"], capture_output=True, text=True, cwd=tmp_path)
                if not sdk or sdk.returncode:
                    pytest.skip("no .NET SDK is installed")
                text = text.replace("NET_TFM", f"net{sdk.stdout.split('.')[0]}.0")
            p.write_bytes(text.encode("utf-8"))
    before = run(app, root)
    plan = fix.plan(str(root), [app.rule])
    assert [f.rule_id for f in plan.fixed] == [app.rule], (plan.fixed, plan.skipped)
    assert plan.apply()
    after = run(app, root)
    assert after["normal"] == before["normal"], "the fix changed what the app does"
    assert after["risk"] != before["risk"], "the fix changed nothing that matters"


def test_every_fixer_has_a_behaviour_test():
    assert {a.rule for a in APPS.values()} == set(fix.FIXERS)
