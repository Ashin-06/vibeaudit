# Why vibeaudit misses tuned2 and tuned3 locations

One line per missed location, measured on main at 836af8a with the benchmark's own scoring (a finding of an accepted
rule in the file within 3 lines of the location). Only tuning splits are listed: tuned2 and tuned3 in `recall.json`
(authorization) and `tuned3.json` (traversal, SSRF, SQL and command injection). Held-out splits are not read here.

Cause codes:
- **anchor**: the flow is found, or the finding would be, but it is reported at the sink in another function or file,
  more than 3 lines from the line the fix changed (usually where the value enters or is assembled).
- **source**: the untrusted value comes from somewhere the engine does not model as a source.
- **sink**: the dangerous call is not modelled as a sink.
- **validator**: the fix tightens a check (regex, denylist, IP test) that existed already; taint analysis cannot tell a
  weak check from a strong one.
- **logic**: an authorization or ownership decision; no taint rule models it.
- **rule absent**: no rule covers this kind of flaw.

## tuned3.json (injection half), 18 misses of 20

| Class | Repository, file | Cause | Root cause |
| --- | --- | --- | --- |
| ssrf | bbot docker_pull.py | source | Token URL taken from a registry's `WWW-Authenticate` header, a remote response; responses are not sources. |
| sqli | DB-GPT api_editor_v1.py | sink | Raw SQL from a FastAPI `Body()` dict sent to `db_conn.query_ex(sql)`; connector `query*` methods were not SQL sinks. **Fixed.** |
| command | glances actions.py | validator | Shell-operator denylist misses operators; the rendered command is already a reported sink. |
| command | cai sshpass.py | anchor | Tool args go through an imported `run_command` wrapper; the finding lands in common.py, not at the call. |
| path | siyuan mcp/tools/asset.go | source + anchor | Go MCP tool `args map[string]any` is not a source, and the file sink is in another package. |
| path | gitea dump.go | source | Release tag names from a migrated remote repository, not request data. |
| path | mcp-toolbox http.go | validator | Templated URL path checked too late; no rule models template path params escaping the base. |
| path | gogs repo_editor.go | rule absent | Symlink check before overwrite; stored upload names, not request data at this point. |
| sqli | openmeter utils_query.go | sink | `sb.Select(fmt.Sprintf("...'%s'", sqlbuilder.Escape(x)))`: query-builder column clauses were not SQL sinks. **Fixed** (GO004). |
| sqli | navidrome artist_repository.go | sink + validator | Formatted squirrel map key (`NotEq{fmt.Sprintf(...)}`); the fix keeps the Sprintf behind an allowlist map lookup. |
| command | picoclaw shell.go | validator | Regex denylist of dangerous shell commands is incomplete. |
| path | argo-workflows executor.go | rule absent | Tar symlink target not confined (zip-slip through `Linkname`). |
| path | contao ImagesController.php | source + sink | Symfony route param `string $path` of a dynamically registered route; the image factory is not a file sink. |
| path | TYPO3 FileDownloadController.php | logic | Files collected by identifier without a read-permission check. |
| ssrf | nukeviet ini.php | source | URL built from `NV_SERVER_NAME`, a constant defined from the Host header in another file. |
| sqli | pimcore ClassDefinition.php | validator | Unanchored `preg_match` lets SQL through after a valid prefix. |
| sqli | openstamanager aggiornamenti/actions.php | source + sink | Request read through the project's own `post()`/`filter()` helpers, rows iterated by `foreach`, run by `$dbo->query()`; none of the three was modelled. **Fixed.** |
| sqli | openstamanager contratti/ajax/select.php | source | `$superselect` is set by the framework in another file (AJAX.php) from request options. |

## recall.json tuned2, 34 misses of 47

| Class | Repository, file | Cause | Root cause |
| --- | --- | --- | --- |
| path | praktor telegram/bot.go | source + sink | Telegram attachment names are not sources; the volume writer is not a file sink. |
| tenant | mem0 memory/main.py | logic | Scope key built from unescaped ids can collide across tenants. |
| idor | wger manager/api/permissions.py | logic | Template objects readable by anyone in a DRF permission class. |
| idor | grav-plugin-api UsersController.php | logic | Self-edit allow-list includes the `access` field (mass assignment). |
| idor | new-api video_proxy.go | logic | Task looked up by id only, not by the calling user. |
| idor | khoj routers/notion.py | logic | OAuth callback trusts the user id carried in `state`. |
| injection | torrentpier modcp.php | anchor | Fix casts the `$_REQUEST` ids at lines 76-78; the SQL sink is `DB()->fetch_row($sql)` 40 lines later (now found there). |
| path | panel LocaleController.php | anchor | Fix validates the locale where it is read; the translation-loader sink is in the loop below. |
| path | openhole public_proxy.go | sink | Request path forwarded over the tunnel protocol; the tunnel client's file serving is not modelled. |
| command | mcp-ssh-manager database-manager.js | source + anchor | Command builder takes options from tool args in another file; the remote `ssh.execCommand` sink is elsewhere. |
| idor | agent-router mcpproxy.go | logic | MCP session resumed from its id without checking the caller's subject. |
| ssrf | LightRAG markdown/parser.py | validator | IPv6 embedded-IPv4 check incomplete. |
| tenant | PraisonAI project_service.py | logic | Stats queried by project id without the workspace. |
| path | atomic-agents-stack dashboard/serve.py | anchor | Path built at 73, sink inside the `_serve_file` helper. |
| command | mcp-for-stata do.py | anchor | Log name built at 82; the command sink is at 226 and 361. |
| command | nmap-mcp-server index.ts | anchor | Command string assembled at 34-42; `exec` at 63 is where BE002 fires. |
| auth | line-desktop-mcp server.js | rule absent | HTTP MCP transport bound to 0.0.0.0 with no auth, in a file the MCP rules do not see as a server. |
| tenant | Flowise organization.controller.ts | logic | Subscription id from the query not matched to the caller's organization. |
| idor | openwisp-ipam admin.py | logic | Admin export view acts on a subnet id without an organization check. |
| idor | statamic cms NavigationPagesController.php | logic | Navigation loaded without an authorization check. |
| path | filebrowser-vvp7 http/media.go | anchor | Found in utils/media.go "passed in through the call at media.go:63"; scored location is the call. |
| idor | kimai InvoiceController.php | logic | Customer ids from the request without a customer access check. |
| injection | craft commerce InventoryController.php | anchor | Sort field read at 254-257; BE001 fires at the `orderBy` on 265. |
| auth | arcane auth/middleware.go | logic | Token path skips the admin-required check. |
| ssrf | pyload WindowsPhoneNotify.py | source | URL from plugin config (stored setting), not request data. |
| xss | listmonk-jmr4 CampaignPreview.vue | rule absent | Unsandboxed iframe preview of campaign HTML. |
| idor | neko api/session.go | logic | Whole profile, permissions included, bound from the request body. |
| path | OpenList fsbatch.go | anchor | Fix adds a check in the loop at 188-191; the rename sink is further down. |
| idor | admidio events_function.php | logic | Participation changed for a user id without a leader check. |
| ssrf | opencve notifications.py | source | Webhook URL from a stored project setting. |
| path | goploy deploy/handler.go | source + anchor | Request bound by the project's own `gp.Decode(&x)`; the file sink is later. |
| command | mcp-ssh-manager-qwwm health-monitor.js | source + anchor | Service name from tool args in another file, built into a remote shell script here. |
| path | PraisonAI-gxmw file_memory.py | source | `user_id` is a library constructor argument; the path sink is in other methods. |
| path | token-optimizer-mcp web-server.ts | anchor | Path built at 74-76; BE006 fires at the read on 88. |

## recall.json tuned3 (authorization half), 12 misses of 19

| Class | Repository, file | Cause | Root cause |
| --- | --- | --- | --- |
| tenant | anything-llm workspaceParsedFiles.js | logic | Parsed file moved by id without checking its workspace. |
| rag | anything-llm chats/index.js | logic | Chat history for the prompt loaded without the user id. |
| rag | LibreChat methods/file.ts | logic | Retrieval files looked up by id without ownership. |
| idor | MaxKB chat/serializers/chat.py | logic | Chat record from the request not matched to the chat user. |
| mcp-tool | nocodb mcp.service.ts | logic | MCP token tools act on a base without a role check. |
| idor | askbot avatar_views.py | logic | Decorator compares a string user id with an int, so the owner check never matches the intent. |
| auth | django-mdeditor views.py | logic | Upload view has no login requirement (class-based view, no route the auth rules see). |
| auth | calibre-web shelf.py | logic | Route reaches a helper without the shelf permission check. |
| idor | geolens router_metadata.py | logic | Access helper allows anonymous where edit is needed. |
| mcp-tool | deeptutor agentic_pipeline.py | logic | Knowledge base chosen by name without an access check. |
| idor | superset importers/v1/utils.py | logic | Import overwrites a chart by uuid before the owner check. |
| idor | weblate api/views.py | logic | Task result object returned without the project access filter. |

## Groups

| Cause | tuned3.json | tuned2 | tuned3 authz | Total |
| --- | --- | --- | --- | --- |
| logic (authorization) | 1 | 14 | 12 | 27 |
| anchor (found at the sink, fix elsewhere) | 1 (+1 shared) | 9 (+3 shared) | 0 | 10 (+4) |
| source not modelled | 4 (+3 shared) | 3 (+4 shared) | 0 | 7 (+7) |
| validator too weak | 4 (+1 shared) | 1 | 0 | 5 (+1) |
| sink not modelled | 2 (+3 shared) | 1 (+1 shared) | 0 | 3 (+4) |
| rule absent | 2 | 2 | 0 | 4 |

("shared" counts a location with two causes once in each.)

## What changed in the engine

Fixed generically, not per advisory:
- **PHP sources from project helpers.** A global project function that returns request data (it reads a superglobal or
  calls another such helper, to a fixpoint, and its return is not a sanitizer, cast or yes/no test) becomes a source at
  its call sites: `post('id')`, `filter('op')`. Methods are followed inside the fixpoint (`Filter::getValue`) but only
  through `self::`, `static::` or their own class, and never become sources themselves (a method named `get` would make
  every `Arr::get(` request data).
- **PHP loop propagation.** `foreach ($rows as $row)` gives `$row` the taint of `$rows` when `$rows` is request data or a
  plain transform of it (`json_decode`, `explode`); rows a model method returned and list keys stay clean.
- **PHP SQL sinks.** `$dbo`, `DB()`/`db()` handles, and fetch-style wrapper methods (`fetch_row`, `fetchAll`,
  `get_results`, `getRow`, ...) on database receivers.
- **PHP validation.** A value checked by `preg_match` in the same function counts as validated (precision; this is
  what the openstamanager fix does).
- **Python SQL sinks.** Raw-query entry points (`exec_driver_sql`, `execute_sql`, `run_sql`, `fetchrow`, `fetchval`,
  `mogrify`, ...) always, and `query`/`query_ex`/`fetch`/`sql` on receivers named like a database handle (never on an
  index or LLM receiver). Only tainted flows are reported there (a formatted table name is not), and a whole query
  screened by a pattern or keyword check that returns first is not reported.
- **Go query builders.** `Select`/`Column`/`OrderBy`/`GroupBy`/`Expr` given `fmt.Sprintf` with a value placeholder
  inside SQL quotes (`'%s'`) is GO004.

Not changed, and why:
- **anchor** is the largest group after authorization logic. The engine already records the source and the call path
  in `evidence.flow`; counting a flow whose evidence passes through the location is a scoring change, left to decide
  separately rather than done here.
- **logic** misses need per-pattern authorization reasoning (ownership filters, role checks), not taint.
- **validator** misses need checks that judge a specific validator's strength.
- Response headers, stored settings and library constructor arguments as sources would each add noise across the
  corpus (paginated `next` links, admin-configured webhooks) for one case apiece.
