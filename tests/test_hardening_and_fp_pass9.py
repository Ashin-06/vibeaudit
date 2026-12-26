"""Pass 9 precision & hardening regression tests (paired TP-fires + safe-no-FP)."""
from __future__ import annotations

from pathlib import Path

from vibeaudit.scanner import scan


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _rules(root: Path, *rule_ids: str) -> list[tuple[str, int, str]]:
    res = scan(root)
    wanted = set(rule_ids)
    return sorted(
        (f.file, f.line, f.rule_id)
        for f in res.findings
        if not wanted or f.rule_id in wanted
    )


def test_be023_skips_minified_js_but_flags_source(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "public/libs/editor/plugin.min.js",
        'var r = new RegExp("([a-z]+)+$");\n',
    )
    _write(
        tmp_path,
        "app/validate.js",
        'const r = new RegExp("([0-9]+)+#");\n',
    )
    assert _rules(tmp_path, "BE023") == [("app/validate.js", 1, "BE023")]


def test_be021_jvm_static_local_xml_vs_request_xml(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/main/java/app/LocalConfig.java",
        """
import javax.xml.parsers.*;
import javax.servlet.http.*;
public class LocalConfig {
    void load(HttpServletRequest request) throws Exception {
        String user = request.getParameter("username");
        String xmlSource = getServletContext().getRealPath("/WEB-INF/users.xml");
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.parse(xmlSource);
    }
}
""",
    )
    _write(
        tmp_path,
        "src/main/java/app/UploadXml.java",
        """
import javax.xml.parsers.*;
import javax.servlet.http.*;
public class UploadXml {
    void handle(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.parse(request.getInputStream());
    }
}
""",
    )
    assert _rules(tmp_path, "BE021") == [("src/main/java/app/UploadXml.java", 6, "BE021")]


def test_llm023_go_per_account_rate_limit(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app/routes.py",
        """
from fastapi import FastAPI, Depends
import openai
app = FastAPI()
@app.post("/chat")
def chat(user=Depends(get_current_user)):
    return openai.chat.completions.create(model="gpt-4o", messages=[])
""",
    )
    assert _rules(tmp_path, "LLM023") == [("app/routes.py", 6, "LLM023")]
    _write(
        tmp_path,
        "internal/router.go",
        """
package router
func Mount(auth *Router) {
    auth.POST("/system/health-check", middleware.RateLimit(rdb, "rl:", middleware.AccountIDKey, 10, time.Minute), handler)
}
""",
    )
    assert _rules(tmp_path, "LLM023") == []


def test_go004_placeholder_helper_vs_raw_concat(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "internal/repo/query.go",
        """
package repo
func periodOrConds(bounds []int) string {
    conds := "(start = ? AND end = ?)"
    for i := 1; i < len(bounds); i++ {
        conds += " OR (start = ? AND end = ?)"
    }
    return conds
}
func safeList(db *DB, bounds []int) {
    db.Where("module <> ? AND (" + periodOrConds(bounds) + ")", bounds)
}
func unsafeList(db *DB, user string) {
    db.Where("module = '" + user + "'")
}
""",
    )
    hits = _rules(tmp_path, "GO004")
    assert hits == [("internal/repo/query.go", 14, "GO004")]


def test_data010_switch_branches_vs_sequential_writes(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app/api/webhooks/route.ts",
        """
export async function POST(req: Request) {
  const event = await req.json();
  switch (event.type) {
    case 'product.created':
      await prisma.product.upsert({ where: { id: event.id }, create: {}, update: {} });
      break;
    case 'price.created':
      await prisma.price.upsert({ where: { id: event.id }, create: {}, update: {} });
      break;
  }
}
""",
    )
    _write(
        tmp_path,
        "app/api/order/route.ts",
        """
export async function POST(req: Request) {
  const data = await req.json();
  await prisma.order.create({ data });
  await prisma.inventory.update({ where: { id: data.itemId }, data: { qty: 0 } });
}
""",
    )
    hits = _rules(tmp_path, "DATA010")
    assert hits == [("app/api/order/route.ts", 2, "DATA010")]


def test_be016_server_oidc_id_token_vs_unverified_request_jwt(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "auth/google.py",
        """
import jwt
TOKEN_URL = "https://oauth2.googleapis.com/token"
def decode_token(id_token: str):
    return jwt.decode(jwt=id_token, options={"verify_signature": False})
""",
    )
    _write(
        tmp_path,
        "auth/insecure.py",
        """
import jwt
def parse_cookie(raw_token: str):
    return jwt.decode(raw_token, options={"verify_signature": False})
""",
    )
    assert _rules(tmp_path, "BE016") == [("auth/insecure.py", 4, "BE016")]


def test_auth010_skips_dataprotection_token_exchange_only(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "Program.cs",
        """
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapPost("/users/token/{provider}", async (string provider, IDataProtectionProvider dataProtectionProvider, ExternalUserInfo userInfo) =>
{
    var protector = dataProtectionProvider.CreateProtector(provider);
    var providerKey = protector.Unprotect(userInfo.ProviderKey);
    return Results.Ok(providerKey);
});
app.MapPost("/users/login", async (LoginRequest req) =>
{
    return Results.Ok(req.Password);
});
""",
    )
    hits = _rules(tmp_path, "AUTH010")
    assert hits == [("Program.cs", 10, "AUTH010")]


def test_qa006_dynamic_import_with_catch_vs_bare_import(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", '{"name": "demo"}\n')
    _write(
        tmp_path,
        "src/i18n.ts",
        """
export const ok = async () => import("./generated.json").catch(() => ({}));
export const bad = async () => import("./missing.json");
""",
    )
    hits = _rules(tmp_path, "QA006")
    assert hits == [("src/i18n.ts", 3, "QA006")]


def test_auth001_and_auth004_php_and_rails_exemptions(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "routes/api.php",
        """<?php
Route::delete('me', LogoutController::class);
Route::post('/telegram/webhook/' . config('services.telegram.webhook'), [TelegramWebhookController::class, 'store']);
Route::post('/notes', [NoteController::class, 'store']);
""",
    )
    _write(
        tmp_path,
        "app/Http/Controllers/LogoutController.php",
        """<?php
class LogoutController {
    public function __invoke() {
        $this->tokens()->delete();
    }
}
""",
    )
    _write(
        tmp_path,
        "app/Http/Controllers/TelegramWebhookController.php",
        """<?php
class TelegramWebhookController {
    public function store() {
        $this->save();
    }
}
""",
    )
    _write(
        tmp_path,
        "app/Http/Controllers/NoteController.php",
        """<?php
class NoteController {
    public function store() {
        Note::create([]);
    }
}
""",
    )
    _write(
        tmp_path,
        "config/routes.rb",
        """
Rails.application.routes.draw do
  resources :users, only: [:create, :update]
end
""",
    )
    _write(
        tmp_path,
        "app/controllers/application_controller.rb",
        """
class ApplicationController < ActionController::Base
  before_action :authenticated
end
""",
    )
    _write(
        tmp_path,
        "app/controllers/users_controller.rb",
        """
class UsersController < ApplicationController
  skip_before_action :authenticated, only: [:create]
  def create
    user = User.create!(params)
    session[:user_id] = user.id
  end
  def update
    user = User.find(params[:id])
    user.update(params)
  end
end
""",
    )
    assert _rules(tmp_path, "AUTH004") == []
    auth1 = _rules(tmp_path, "AUTH001")
    assert ("routes/api.php", 4, "AUTH001") in auth1
    assert not any(f == "routes/api.php" and ln == 2 for f, ln, _ in auth1)
    assert not any(f == "app/controllers/users_controller.rb" and ln == 4 for f, ln, _ in auth1)


def test_sec011_ternary_relative_path_regex_and_demo(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/config.ts",
        """
export const CHANGE_PWD = "./api/v1/users/me/password";
export const res = { method: useCustom ? 'custom_password' : 'email_setup' };
export const demo = { password: 'demo' };
export const real = { password: 'SuperSecretValue99!' };
""",
    )
    _write(
        tmp_path,
        "src/scrub.py",
        """
import re
def clean(q):
    return re.sub(r'(?<=password:")(.*)(?=")', "*****", q)
""",
    )
    assert _rules(tmp_path, "SEC011") == [("src/config.ts", 5, "SEC011")]


def test_sec006_and_cfg017_public_and_empty_env(tmp_path: Path) -> None:
    _write(
        tmp_path,
        ".env",
        """
VITE_SUPABASE_PROJECT_ID="abc123"
VITE_SUPABASE_URL="https://abc123.supabase.co"
VITE_SUPABASE_PUBLISHABLE_KEY="eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig"
""",
    )
    _write(
        tmp_path,
        "scripts/docker/.env.production",
        "APP_NAME=Demo\nAPP_KEY=\n",
    )
    _write(
        tmp_path,
        "Dockerfile",
        "FROM php:8.2\nCOPY scripts/docker/.env.production .env\n",
    )
    _write(
        tmp_path,
        "Dockerfile.bad",
        "FROM python:3.12\nARG OPENAI_API_KEY\nENV OPENAI_API_KEY=$OPENAI_API_KEY\n",
    )
    assert _rules(tmp_path, "SEC006") == []
    assert _rules(tmp_path, "CFG017") == [("Dockerfile.bad", 2, "CFG017")]


def test_ui_pass9_ui014_ui002_ui003_ui016(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/app.css",
        """
.custom-emoji { width: 1.25em; height: 1.25em; }
.fluid { width: 100%; height: auto; }
.avatar-disc img { width: 100%; height: 100%; }
.dot:focus { fill-opacity: 1; outline: none; }
.range:focus { outline: none; }
.range:focus::-webkit-slider-thumb { box-shadow: 0 0 0 2px #00f; }
.bad-btn:focus { outline: none; }
""",
    )
    _write(
        tmp_path,
        "src/petclinic.css",
        "/*! Bootstrap v5.1.3 */\n.btn:focus { outline: none; }\n",
    )
    _write(
        tmp_path,
        "resources/ckeditor/skins/moono-lisa/editor.css",
        "a:focus { outline: none; }\n",
    )
    _write(
        tmp_path,
        "src/Avatar.tsx",
        """
const SIZES = { md: 'w-8 h-8' };
const FLUID = 'w-full';
export function Avatar({ size, url }: { size: 'md'; url: string }) {
  const shape = `${SIZES[size]} rounded-full`;
  return <img src={url} alt="avatar" className={`${shape} object-cover`} />;
}
export function Emoji({ url }: { url: string }) {
  return <img src={url} alt="e" className="custom-emoji inline-block" />;
}
export function BadImg({ url }: { url: string }) {
  return <img src={url} alt="bad" className="plain" />;
}
export function BadFluid({ url }: { url: string }) {
  return <img src={url} alt="fluid" className="fluid" />;
}
export function BadWidthOnly({ url }: { url: string }) {
  return <img src={url} alt="wonly" className={FLUID} />;
}
""",
    )
    _write(
        tmp_path,
        "templates/card.html",
        '<span class="avatar-disc{% if active %} is-active{% endif %}"><img src="/a.png" alt=""></span>\n',
    )
    _write(
        tmp_path,
        "src/Dropdown.tsx",
        """
export function Drop({ setOpen }: any) {
  return (
    <div className="absolute z-40" onClick={() => setOpen(false)}>
      <a href="/x">x</a>
    </div>
  );
}
export function Hover({ isCoarsePointer, setOpen }: any) {
  return (
    <span onPointerEnter={() => setOpen(true)} onClick={() => { if (!isCoarsePointer()) return; setOpen(true); }}>
      tip
    </span>
  );
}
""",
    )
    _write(
        tmp_path,
        "src/Input.vue",
        """
<script setup>
defineProps({ modelValue: String });
</script>
<template>
  <input :value="modelValue" />
</template>
""",
    )
    assert _rules(tmp_path, "UI014") == [
        ("src/Avatar.tsx", 12, "UI014"),
        ("src/Avatar.tsx", 15, "UI014"),
        ("src/Avatar.tsx", 18, "UI014"),
    ]
    assert _rules(tmp_path, "UI002") == []
    assert _rules(tmp_path, "UI003") == []
    assert _rules(tmp_path, "UI016") == [
        ("src/app.css", 8, "UI016"),
        ("src/petclinic.css", 2, "UI016"),
    ]
