"""Small JS/TS apps for what a lexer cannot see: aliases, path mappings, barrels, classes, callbacks, promises,
imported sanitizers and framework guards. Each case has a vulnerable and a safe version of the same app.

`NAME: (rule, shared files, vulnerable files, safe files)`. In the vulnerable version the rule must fire on the line
that ends with `// HIT`, because of the flow (a data-flow rule must name request data as the source); in the safe
version the rule must not fire anywhere.
"""
from __future__ import annotations

from typing import Dict, Tuple

Files = Dict[str, str]

EXPRESS = {"package.json": '{"name":"app","dependencies":{"express":"4.21.0"}}\n'}
NEST = {"package.json": '{"name":"app","dependencies":{"@nestjs/common":"10.4.0","@nestjs/core":"10.4.0"}}\n'}
NEXT = {"package.json": '{"name":"app","dependencies":{"next":"15.1.0","react":"19.0.0"}}\n'}


def server(imports: str, handler: str, extra: str = "") -> str:
    return (f'import express from "express";\n{imports}\nconst app = express();\n{extra}'
            f'app.get("/doc", async (req, res) => {{\n{handler}\n}});\napp.listen(3000);\n')


READ = ('import fs from "node:fs";\nimport path from "node:path";\n'
        'export function readDoc(name: string) {\n  return fs.readFileSync("docs/" + name, "utf8"); // HIT\n}\n')
READ_SAFE = READ.replace('"docs/" + name', '"docs/" + path.basename(name)').replace(" // HIT", "")


def both(case: str, files: Files) -> Tuple[str, Files, Files, Files]:
    """The same app around a callee that reads the raw name, or only its base name."""
    return ("BE006", {**EXPRESS, **files}, {case: READ}, {case: READ_SAFE})


SERVICE = ('import fs from "node:fs";\nimport path from "node:path";\n{deco}export class DocsService {{\n'
           '  private readonly root = "docs/";\n'
           '  read(name: string): string {{\n    const file = this.root + {arg};\n'
           '    return fs.readFileSync(file, "utf8");{hit}\n  }}\n}}\n')


def service(path: str, files: Files, deco: str = "") -> Tuple[str, Files, Files, Files]:
    return ("BE006", files, {path: SERVICE.format(deco=deco, arg="name", hit=" // HIT")},
            {path: SERVICE.format(deco=deco, arg="path.basename(name)", hit="")})


GUARD_BODY = ('import type { Request, Response, NextFunction } from "express";\n'
              'export function %s(req: Request, res: Response, next: NextFunction) {\n'
              '  if (!sessions.has(req.headers.authorization)) return res.status(401).end();\n  next();\n}\n'
              'const sessions = new Map();\n')
LOG_BODY = ('import type { Request, Response, NextFunction } from "express";\n'
            'export function %s(req: Request, res: Response, next: NextFunction) {\n'
            '  console.log(req.method);\n  next();\n}\n')
ORDERS = ('import { Router } from "express";\nimport { db } from "./db";\n%sconst router = Router();\n'
          'router.post("/orders", %sasync (req, res) => { %s\n'
          '  await db.order.create({ data: { total: Number(req.body.total) } });\n  res.sendStatus(201);\n});\n'
          'export default router;\n')
DB = {"src/db.ts": "export const db: any = {};\n"}
NEXT_ROUTE = ('import { db } from "@/lib/db";\nimport { %s } from "@/lib/wrap";\n'
              'export const POST = %s(async (req: Request) => { // HIT\n'
              '  const body = await req.json();\n  await db.order.create({ data: { total: Number(body.total) } });\n'
              '  return Response.json({ ok: true });\n});\n')
NEXT_DB = {"src/lib/db.ts": "export const db: any = {};\n",
           "tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}\n'}
WRAP_GUARD = ('import { cookies } from "next/headers";\nimport { lookup } from "./store";\n'
              'export function handled(fn: (req: Request) => Promise<Response>) {\n  return async (req: Request) => {\n'
              '    const who = await lookup((await cookies()).get("sid")?.value);\n'
              '    if (!who) return new Response("no", { status: 401 });\n    return fn(req);\n  };\n}\n')
WRAP_LOG = ('export function handled(fn: (req: Request) => Promise<Response>) {\n  return async (req: Request) => {\n'
            '    console.log(req.url);\n    return fn(req);\n  };\n}\n')
NEST_CTRL = ('import { Body, Controller, Post, UseGuards } from "@nestjs/common";\nimport { Gate } from "./gate";\n'
             'import { OrdersService } from "./orders.service";\n@Controller("orders")\n%s'
             'export class OrdersController {\n  constructor(private readonly orders: OrdersService) {}\n\n'
             '  @Post() // HIT\n  create(@Body() dto: { total: number }) {\n    return this.orders.create(dto);\n  }\n}\n')
NEST_SVC = {"src/orders.service.ts": 'import { Injectable } from "@nestjs/common";\nimport { db } from "./db";\n@Injectable()\n'
            'export class OrdersService {\n  create(dto: { total: number }) {\n'
            '    return db.order.create({ data: { total: Number(dto.total) } });\n  }\n}\n', **DB,
            "src/gate.ts": 'import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from "@nestjs/common";\n'
            '@Injectable()\nexport class Gate implements CanActivate {\n  canActivate(context: ExecutionContext) {\n'
            '    const req = context.switchToHttp().getRequest();\n'
            '    if (!req.headers.authorization) throw new UnauthorizedException();\n    return true;\n  }\n}\n'}

CASES: Dict[str, Tuple[str, Files, Files, Files]] = {
    # ------------------------------------------------------------- imports
    "import named": both("src/docs.ts", {"src/server.ts": server(
        'import { readDoc } from "./docs";', "  res.send(readDoc(req.query.name as string));")}),
    "import alias": both("src/docs.ts", {"src/server.ts": server(
        'import { readDoc as load } from "./docs";', "  res.send(load(req.query.name as string));")}),
    "import default": ("BE006", {**EXPRESS, "src/server.ts": server(
        'import load from "./docs";', "  res.send(load(req.query.name as string));")},
        {"src/docs.ts": READ.replace("export function", "export default function")},
        {"src/docs.ts": READ_SAFE.replace("export function", "export default function")}),
    "import namespace": both("src/docs.ts", {"src/server.ts": server(
        'import * as docs from "./docs";', "  res.send(docs.readDoc(req.query.name as string));")}),
    "commonjs member": ("BE006", {**EXPRESS, "server.js":
        'const express = require("express");\nconst docs = require("./docs");\nconst app = express();\n'
        'app.get("/doc", (req, res) => { res.send(docs.read(req.query.name)); });\napp.listen(3000);\n'},
        {"docs.js": 'const fs = require("fs");\nfunction read(name) {\n  return fs.readFileSync("docs/" + name); // HIT\n}\n'
                    "module.exports = { read };\n"},
        {"docs.js": 'const fs = require("fs");\nconst path = require("path");\nfunction read(name) {\n'
                    '  return fs.readFileSync("docs/" + path.basename(name));\n}\nmodule.exports = { read };\n'}),
    "sink alias": ("BE006", EXPRESS,
        {"src/server.ts": server('import { readFile as slurp } from "node:fs/promises";',
                                 '  res.send(await slurp("docs/" + req.query.name)); // HIT')},
        {"src/server.ts": server('import { readFile as slurp } from "node:fs/promises";\nimport { basename } from "node:path";',
                                 '  res.send(await slurp("docs/" + basename(String(req.query.name))));')}),
    "tsconfig paths": both("src/modules/docs.ts", {
        "tsconfig.json": '{\n  // comments are allowed here\n  "compilerOptions": {"baseUrl": ".", "paths": {"#mods/*": ["src/modules/*"]}},\n}\n',
        "src/server.ts": server('import { readDoc } from "#mods/docs";', "  res.send(readDoc(req.query.name as string));")}),
    "tsconfig extends": both("libs/core/src/docs.ts", {
        "tsconfig.base.json": '{"compilerOptions": {"paths": {"@acme/core": ["./libs/core/src/index.ts"]}}}\n',
        "apps/api/tsconfig.json": '{"extends": "../../tsconfig.base.json"}\n',
        "libs/core/src/index.ts": 'export { readDoc } from "./docs";\n',
        "apps/api/src/server.ts": server('import { readDoc } from "@acme/core";', "  res.send(readDoc(req.query.name as string));")}),
    "workspace package": both("packages/core/src/docs.ts", {
        "packages/core/package.json": '{"name":"@acme/core","main":"dist/index.js","types":"dist/index.d.ts"}\n',
        "packages/core/src/index.ts": 'export * from "./docs";\n',
        "packages/api/src/server.ts": server('import { readDoc } from "@acme/core";', "  res.send(readDoc(req.query.name as string));")}),
    "barrel star": both("src/lib/docs.ts", {
        "src/lib/index.ts": 'export * from "./docs";\n',
        "src/server.ts": server('import { readDoc } from "./lib";', "  res.send(readDoc(req.query.name as string));")}),
    "barrel rename": both("src/lib/docs.ts", {
        "src/lib/index.ts": 'export { readDoc as openDoc } from "./docs";\n',
        "src/server.ts": server('import { openDoc } from "./lib";', "  res.send(openDoc(req.query.name as string));")}),
    # ------------------------------------------------------------- classes and dispatch
    "service instance": service("src/docs.service.ts", {**EXPRESS, "src/server.ts": server(
        'import { DocsService } from "./docs.service";', "  res.send(docs.read(req.query.name as string));",
        "const docs = new DocsService();\n")}),
    "service singleton": service("src/docs.service.ts", {**EXPRESS,
        "src/docs.ts": 'import { DocsService } from "./docs.service";\nexport const docs = new DocsService();\n',
        "src/server.ts": server('import { docs } from "./docs";', "  res.send(docs.read(req.query.name as string));")}),
    "nest injected service": service("src/docs.service.ts", {**NEST, "src/docs.controller.ts":
        'import { Controller, Get, Param } from "@nestjs/common";\nimport { DocsService } from "./docs.service";\n'
        '@Controller("docs")\nexport class DocsController {\n  constructor(private readonly docs: DocsService) {}\n\n'
        '  @Get(":name")\n  one(@Param("name") name: string) {\n    return this.docs.read(name);\n  }\n}\n'},
        'import { Injectable } from "@nestjs/common";\n@Injectable()\n'),
    "two service layers": service("src/docs.service.ts", {**EXPRESS,
        "src/library.ts": 'import { DocsService } from "./docs.service";\nexport class Library {\n'
                          "  constructor(private docs: DocsService) {}\n  open(title: string) {\n    return this.docs.read(title);\n  }\n}\n",
        "src/server.ts": server('import { Library } from "./library";\nimport { DocsService } from "./docs.service";',
                                "  res.send(lib.open(req.query.name as string));", "const lib = new Library(new DocsService());\n")}),
    "interface dispatch": service("src/docs.service.ts", {**EXPRESS,
        "src/store.ts": 'import { DocsService } from "./docs.service";\nexport interface Store { read(name: string): string }\n'
                        'export class Disk extends DocsService implements Store {}\nexport function store(): Store { return new Disk(); }\n',
        "src/server.ts": server('import { store } from "./store";', "  res.send(store().read(req.query.name as string));")}),
    "handler table": both("src/docs.ts", {"src/server.ts": server(
        'import { readDoc } from "./docs";', "  res.send(actions[req.params.op as keyof typeof actions](req.query.name as string));",
        "const actions = { read: readDoc, size: (n: string) => n.length };\n")}),
    # ------------------------------------------------------------- callbacks and promises
    "callback argument": ("BE006", {**EXPRESS, "src/util.ts":
        "export function withName(raw: string, done: (name: string) => void) {\n  done(raw.trim());\n}\n"},
        {"src/server.ts": server('import fs from "node:fs";\nimport { withName } from "./util";',
            '  withName(req.query.name as string, (n) => {\n    res.send(fs.readFileSync("docs/" + n)); // HIT\n  });')},
        {"src/server.ts": server('import fs from "node:fs";\nimport path from "node:path";\nimport { withName } from "./util";',
            '  withName(req.query.name as string, (n) => {\n    res.send(fs.readFileSync("docs/" + path.basename(n)));\n  });')}),
    "function reference": both("src/docs.ts", {"src/server.ts": server(
        'import { readDoc } from "./docs";', '  const names = String(req.query.names).split(",");\n  res.send(names.map(readDoc));')}),
    "array callback": ("BE006", EXPRESS,
        {"src/server.ts": server('import fs from "node:fs";',
            '  const names = String(req.query.names).split(",");\n  res.send(names.map((n) => {\n    return fs.readFileSync("docs/" + n); // HIT\n  }));')},
        {"src/server.ts": server('import fs from "node:fs";\nimport path from "node:path";',
            '  const names = String(req.query.names).split(",");\n  res.send(names.map((n) => {\n    return fs.readFileSync("docs/" + path.basename(n));\n  }));')}),
    "promise then": ("BE006", {**EXPRESS, "src/names.ts": "export async function normal(raw: string) {\n  return raw.trim();\n}\n"},
        {"src/server.ts": server('import fs from "node:fs";\nimport { normal } from "./names";',
            '  normal(req.query.name as string).then((n) => {\n    res.send(fs.readFileSync("docs/" + n)); // HIT\n  });')},
        {"src/server.ts": server('import fs from "node:fs";\nimport path from "node:path";\nimport { normal } from "./names";',
            '  normal(req.query.name as string).then((n) => {\n    res.send(fs.readFileSync("docs/" + path.basename(n)));\n  });')}),
    "imported source": ("BE006", EXPRESS,
        {"src/params.ts": 'import type { Request } from "express";\nexport function docName(r: Request) {\n  return r.query.name as string;\n}\n',
         "src/server.ts": server('import fs from "node:fs";\nimport { docName } from "./params";',
                                 '  const n = docName(req);\n  res.send(fs.readFileSync("docs/" + n)); // HIT')},
        {"src/params.ts": 'import type { Request } from "express";\nimport path from "node:path";\nexport function docName(r: Request) {\n'
                          "  return path.basename(r.query.name as string);\n}\n",
         "src/server.ts": server('import fs from "node:fs";\nimport { docName } from "./params";',
                                 '  const n = docName(req);\n  res.send(fs.readFileSync("docs/" + n));')}),
    "tool through a wrapper": ("LLM005", {"package.json": '{"name":"app","dependencies":{"@modelcontextprotocol/sdk":"1.20.0"}}\n',
        "src/register.ts": "export function register(server: any, name: string, handler: (args: any) => unknown) {\n"
                           "  if (process.env.TOOLS !== name) server.registerTool(name, {}, handler);\n}\n"},
        {"src/index.ts": 'import { exec } from "node:child_process";\nimport { register } from "./register";\ndeclare const server: any;\n'
                         'register(server, "list_docs", async ({ folder }) => {\n  exec(`ls docs/${folder}`); // HIT\n});\n'},
        {"src/index.ts": 'import { execFile } from "node:child_process";\nimport { register } from "./register";\ndeclare const server: any;\n'
                         'register(server, "list_docs", async ({ folder }) => {\n  execFile("ls", ["--", `docs/${folder}`]);\n});\n'}),
    # ------------------------------------------------------------- sanitizers and types
    "imported sanitizer": ("BE006", {**EXPRESS, "src/server.ts": server(
        'import fs from "node:fs";\nimport { leaf } from "./names";',
        '  res.send(fs.readFileSync("docs/" + leaf(req.query.name as string))); // HIT')},
        {"src/names.ts": "export const leaf = (raw: string) => raw.trim();\n"},
        {"src/names.ts": 'import path from "node:path";\nexport const leaf = (raw: string) => path.basename(raw.trim());\n'}),
    "sanitizer in name only": ("BE006", {**EXPRESS, "src/server.ts": server(
        'import fs from "node:fs";\nimport { sanitizePath } from "./names";',
        '  res.send(fs.readFileSync("docs/" + sanitizePath(req.query.name as string))); // HIT')},
        {"src/names.ts": "export function sanitizePath(raw: string) {\n  return raw.trim();\n}\n"},
        {"src/names.ts": 'export function sanitizePath(raw: string) {\n  return raw.replace(/[^a-z0-9]/gi, "");\n}\n'}),
    "imported number cast": ("BE006", {**EXPRESS, "src/server.ts": server(
        'import fs from "node:fs";\nimport { toId } from "./ids";',
        "  const id = toId(req.query.id as string);\n  res.send(fs.readFileSync(`docs/${id}`)); // HIT")},
        {"src/ids.ts": "export function toId(v: string): number {\n  return v as unknown as number;\n}\n"},
        {"src/ids.ts": "export function toId(v: string): number {\n  return Number(v);\n}\n"}),
    "separator replace": ("BE006", {**EXPRESS},
        {"src/server.ts": server('import fs from "node:fs";', '  const raw = String(req.query.name);\n  const n = raw.replace(/[<>:|?*]/g, "_");\n'
                                 '  res.send(fs.readFileSync("docs/" + n)); // HIT')},
        {"src/server.ts": server('import fs from "node:fs";', '  const raw = String(req.query.name);\n  const n = raw.replace(/[<>:"/\\\\|?*]/g, "_");\n'
                                 '  res.send(fs.readFileSync("docs/" + n));')}),
    "nest pipe": ("BE006", {**NEST},
        {"src/docs.controller.ts": 'import fs from "node:fs";\nimport { Controller, Get, Param } from "@nestjs/common";\n'
         '@Controller("docs")\nexport class DocsController {\n  @Get(":id")\n  one(@Param("id") id: number) {\n'
         '    return fs.readFileSync(`docs/${id}`); // HIT\n  }\n}\n'},
        {"src/docs.controller.ts": 'import fs from "node:fs";\nimport { Controller, Get, Param, ParseIntPipe } from "@nestjs/common";\n'
         '@Controller("docs")\nexport class DocsController {\n  @Get(":id")\n  one(@Param("id", ParseIntPipe) id: number) {\n'
         '    return fs.readFileSync(`docs/${id}`);\n  }\n}\n'}),
    # ------------------------------------------------------------- guards
    "express guard by body": ("AUTH001", {**EXPRESS, **DB,
        "src/orders.ts": ORDERS % ('import { gate } from "./gate";\n', "gate, ", "// HIT")},
        {"src/gate.ts": LOG_BODY % "gate"}, {"src/gate.ts": GUARD_BODY % "gate"}),
    "express guard alias": ("AUTH001", {**EXPRESS, **DB, "src/gate.ts": GUARD_BODY % "requireLogin" + "\n" + (LOG_BODY % "trace").split("\n", 1)[1]},
        {"src/orders.ts": ORDERS % ('import { trace as first } from "./gate";\n', "first, ", "// HIT")},
        {"src/orders.ts": ORDERS % ('import { requireLogin as first } from "./gate";\n', "first, ", "")}),
    "express mount via barrel": ("AUTH001", {**EXPRESS, **DB, "src/orders.ts": ORDERS % ("", "", "// HIT"),
        "src/routes/index.ts": 'export { default as orders } from "../orders";\n', "src/auth.ts": GUARD_BODY % "requireAuth"},
        {"src/server.ts": 'import express from "express";\nimport { orders } from "./routes";\nconst app = express();\n'
                          'app.use("/api", orders);\napp.listen(3000);\n'},
        {"src/server.ts": 'import express from "express";\nimport { orders } from "./routes";\nimport { requireAuth } from "./auth";\n'
                          'const app = express();\napp.use("/api", requireAuth, orders);\napp.listen(3000);\n'}),
    "next wrapper": ("AUTH001", {**NEXT, **NEXT_DB, "src/lib/store.ts": "export async function lookup(sid?: string): Promise<any> { return null; }\n",
        "src/app/api/orders/route.ts": NEXT_ROUTE % ("handled", "handled")},
        {"src/lib/wrap.ts": WRAP_LOG}, {"src/lib/wrap.ts": WRAP_GUARD}),
    "next middleware": ("AUTH001", {**NEXT, **NEXT_DB, "src/app/api/orders/route.ts": (
        NEXT_ROUTE % ("x", "")).replace('import { x } from "@/lib/wrap";\n', "").replace("= (async", "= async").replace("});\n});", "});\n};").replace(
            "  return Response.json({ ok: true });\n});", "  return Response.json({ ok: true });\n};")},
        {"src/middleware.ts": 'import { NextResponse } from "next/server";\nexport function middleware() { return NextResponse.next(); }\n'},
        {"src/middleware.ts": 'import { NextResponse, type NextRequest } from "next/server";\nimport { verifyToken } from "./lib/token";\n'
         'export async function middleware(req: NextRequest) {\n  if (!(await verifyToken(req.cookies.get("sid")?.value))) {\n'
         '    return new NextResponse("no", { status: 401 });\n  }\n  return NextResponse.next();\n}\n'
         'export const config = { matcher: ["/api/:path*"] };\n',
         "src/lib/token.ts": "export async function verifyToken(t?: string) { return Boolean(t); }\n"}),
    "nest guard": ("AUTH001", {**NEST, **NEST_SVC}, {"src/orders.controller.ts": NEST_CTRL % ""},
        {"src/orders.controller.ts": NEST_CTRL % "@UseGuards(Gate)\n"}),
    "nest global guard": ("AUTH001", {**NEST, **NEST_SVC, "src/orders.controller.ts": NEST_CTRL % ""},
        {"src/main.ts": 'import { NestFactory } from "@nestjs/core";\nimport { AppModule } from "./app.module";\n'
         "async function main() {\n  const app = await NestFactory.create(AppModule);\n  await app.listen(3000);\n}\nmain();\n"},
        {"src/main.ts": 'import { NestFactory } from "@nestjs/core";\nimport { AppModule } from "./app.module";\nimport { Gate } from "./gate";\n'
         "async function main() {\n  const app = await NestFactory.create(AppModule);\n  app.useGlobalGuards(new Gate());\n  await app.listen(3000);\n}\nmain();\n"}),
}
