"""AI app builders and auth providers in the stack, and Clerk middleware that protects nothing."""
from vibeaudit import Options, scan


def run(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return scan(str(tmp_path), Options(offline=True, external="none", cache=False))


def test_builders_and_providers_in_stack(tmp_path):
    res = run(tmp_path, {
        "package.json": '{"dependencies": {"next": "14.0.0", "@clerk/nextjs": "5.0.0", "resend": "3.0.0"},'
                        ' "devDependencies": {"lovable-tagger": "1.0.0"}}',
        ".replit": "run = \"npm run dev\"\n", "middleware.ts": "import { clerkMiddleware } from '@clerk/nextjs/server';\n"
                                                           "export default clerkMiddleware();\n"})
    assert {"Clerk", "Resend", "Lovable", "Replit"} <= set(res.meta["stack"])
    assert any("clerkMiddleware() without protect()" in n for n in res.meta["notes"])


def test_clerk_middleware_with_protect_is_quiet(tmp_path):
    res = run(tmp_path, {"package.json": '{"dependencies": {"next": "14.0.0", "@clerk/nextjs": "5.0.0"}}',
                         "src/middleware.ts": "import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';\n"
                                              "const isPrivate = createRouteMatcher(['/dashboard(.*)']);\n"
                                              "export default clerkMiddleware(async (auth, req) => {\n"
                                              "  if (isPrivate(req)) await auth.protect();\n});\n"})
    assert not any("clerkMiddleware" in n for n in res.meta["notes"])
