"""Gaps from the 0.27.0 audit: an unauthenticated read by id (AUTH003), a Stripe webhook whose path does not say
webhook (AUTH004), and a SELECT policy using (true) on a table with personal columns (AUTH006)."""
from vibeaudit import Options, scan


def found(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False, include_preview=True))
    return {(f.rule_id, f.file) for f in res.findings}


PKG = '{"dependencies": {"next": "14.0.0", "@prisma/client": "5.0.0", "@supabase/supabase-js": "2.0.0"}}'


def test_read_by_id_without_auth_is_idor(tmp_path):
    got = found(tmp_path, {"package.json": PKG,
        "app/api/doc/route.ts": "export async function GET(req: Request) {\n  const id = new URL(req.url).searchParams.get('id')!;\n"
                                "  return Response.json(await prisma.document.findUnique({ where: { id } }));\n}\n",
        "app/api/product/route.ts": "export async function GET(req: Request) {\n  const id = new URL(req.url).searchParams.get('id')!;\n"
                                    "  return Response.json(await prisma.product.findUnique({ where: { id } }));\n}\n"})
    assert ("AUTH003", "app/api/doc/route.ts") in got
    assert ("AUTH003", "app/api/product/route.ts") not in got  # a public catalogue


def test_stripe_events_make_a_webhook_whatever_the_path(tmp_path):
    got = found(tmp_path, {"package.json": PKG, "app/api/stripe/route.ts": (
        "export async function POST(req: Request) {\n  const event = await req.json();\n"
        "  if (event.type === 'checkout.session.completed') {\n"
        "    await prisma.order.update({ where: { id: event.data.object.id }, data: { paid: true } });\n  }\n"
        "  return Response.json({ ok: true });\n}\n")})
    assert ("AUTH004", "app/api/stripe/route.ts") in got


def test_select_true_on_personal_columns(tmp_path):
    sql = ("create table profiles (id uuid primary key, email text);\ncreate table posts (id uuid primary key, title text);\n"
           "alter table profiles enable row level security;\nalter table posts enable row level security;\n"
           "create policy \"p1\" on profiles for select to authenticated using (true);\n"
           "create policy \"p2\" on posts for select to anon using (true);\n")
    got = found(tmp_path, {"package.json": PKG, "supabase/migrations/001.sql": sql})
    assert ("AUTH006", "supabase/migrations/001.sql") in got
    res = scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False))
    msgs = [f.message for f in res.findings if f.rule_id == "AUTH006"]
    assert len(msgs) == 1 and "profiles" in msgs[0] and "email" in msgs[0]  # posts is a public catalogue
