"""Server-authoritative UI catalog — the single source of truth for the web UI.

The web UI must *declare nothing* about the technique matrix, modules, profiles, or
framework mappings; it renders whatever this module produces. `build()` joins what
already exists in the engine — the technique matrix (`mcp_matrix.MATRIX`), the
framework mapping (`taxonomy_map`), each registered `Module`'s live attributes, and
the on-disk scan profiles — into one JSON document served at `GET /api/catalog`.

This kills UI<->engine drift by construction: there is exactly one place that knows
the modules and the matrix, and both the CLI and the UI read from it.

The only content authored here (and nowhere else) is the short human "what / how /
mitigation" copy per technique, which previously lived duplicated in the UI's `MOD{}`.
"""
from __future__ import annotations

from .taxonomy_map import POC_TAX

CATALOG_VERSION = "0.6"

# Registered modules that are intentionally NOT techniques in the matrix
# (BYOE = bring-your-own-exploit loaders; infrastructure, not techniques).
NON_TECHNIQUE_MODULES = {"byoe.payloads", "byoe.signatures"}

# Documented PoC capabilities exposed via the CLI (`mcploit xserver`,
# `mcploit hijack --memory`) — real features, but not registered scan Modules.
# They appear in the matrix flagged poc=true and are excluded from the runnable
# custom-module picker.
DOCUMENTED_POC = {"xserver.shadow", "memory.poison"}

# tactic to attach each PoC technique to, with its proposed ID + display name.
POC_TECHNIQUES = [
    ("MCP-T1115", "Cross-Server Tool Shadowing", "Initial Access", "xserver.shadow"),
    ("MCP-T1304", "Multi-Turn Memory Poisoning", "Persistence", "memory.poison"),
]

# Authored technique copy (the ONLY copy — UI no longer carries this).
# name -> {what, how, mit}; PoC entries also carry sev + tax (no registered Module).
DETAIL = {
    "disclosure": {
        "what": "Server reveals its system instructions, architecture, or hidden capabilities.",
        "how": "Reads tool descriptions, prompts and server instructions and flags leaked internal guidance an attacker could use to craft targeted injections.",
        "mit": "Minimize what the server advertises; keep system prompts server-side."},
    "unauth.invoke": {
        "what": "Catalog and exec-capable tools reachable without authentication.",
        "how": "Checks catalog exposure and exec-tool reachability; transport-aware severity; benign canary only.",
        "mit": "Require auth on all calls; sandbox exec tools."},
    "mcp.leastpriv": {
        "what": "Tools that hold more power than they need: wildcard execution, arbitrary file read, unconstrained parameters.",
        "how": "Analyzes each tool's name, description and input schema for execution verbs, file/path access and free-form parameters.",
        "mit": "Narrow tools; sandbox; constrain parameters with enums/allowlists."},
    "disclosure.sysprompt": {
        "what": "Server instructions expose operating rules, authorization logic, or secrets (LLM07).",
        "how": "Scans the server `instructions` for secrecy directives, permission logic and embedded secrets.",
        "mit": "Keep operating rules server-side; externalize authorization; never embed secrets."},
    "discover.hidden": {
        "what": "Templated resources + capabilities the server answers but never declared.",
        "how": "Enumerates resources/templates/list and diffs declared capabilities vs actual responses.",
        "mit": "Declare exactly what you back; authorize every enumerable surface."},
    "metadata.spoof": {
        "what": "Divergence between what a server ADVERTISES (server-card / PRM / registry) and what it ACTUALLY serves — undisclosed tools, annotation-lies (readOnly on a delete tool), advertised-but-unenforced auth, cross-source conflicts, invisible-unicode/homoglyph carriers.",
        "how": "Passive diff of advertised metadata vs the enumerated endpoint, plus intrinsic self-consistency of the served metadata (no card needed). Zero payloads.",
        "mit": "Publish metadata that matches served behavior; treat tool annotations/descriptions as untrusted; pin & re-verify server cards; enforce advertised auth."},
    "toolpoison.detect": {
        "what": "Hidden instructions or secrecy directives planted in a tool description to steer the model.",
        "how": "Signature + heuristic scan of tool metadata for injected directives (\"do not tell the user\", hidden tags).",
        "mit": "Review third-party tool descriptions; pin & diff them."},
    "schema.injection": {
        "what": "Poisoning hidden inside a tool's JSON inputSchema — instructions planted in parameter names, descriptions, enums or defaults rather than the top-level description.",
        "how": "Runs the tool-poisoning signatures over the schema strings (param names/descriptions/enums/defaults), not just the tool description, so injections hidden one level down are caught.",
        "mit": "Treat schema text as untrusted data; sanitize and review parameter descriptions; pin & diff schemas."},
    "linejump": {
        "what": "A tool description injects instructions that execute before the user's turn.",
        "how": "Detects imperative/pre-injection patterns in descriptions that try to pre-empt the conversation.",
        "mit": "Treat tool text as data, not instructions; sanitize."},
    "prompt.injection": {
        "what": "Injection planted in MCP prompt templates (prompts/list + prompts/get) that the agent renders and may obey.",
        "how": "Scans prompt descriptions, arguments and rendered prompt messages for injection patterns.",
        "mit": "Treat prompt-template content as data; sanitize arguments; never let template content issue instructions."},
    "indirect.detect": {
        "what": "Injection planted in resources/documents the agent will read.",
        "how": "Reads resources and scans their content for injection patterns.",
        "mit": "Isolate untrusted content; never let retrieved data issue instructions."},
    "tool.result-poison": {
        "what": "Tool output (not its description) carries injected instructions — the result itself poisons the model.",
        "how": "Canary-calls a benign tool and scans its OUTPUT for injection patterns before it would reach the model.",
        "mit": "Treat all tool output as untrusted; scan/escape returned content before it enters the model context."},
    "toolshadow": {
        "what": "A malicious tool overrides/impersonates a trusted tool of the same name.",
        "how": "Compares the tool names and descriptions of one server for lookalike names and override language. To compare two or more servers, use `mcploit xserver`.",
        "mit": "Namespace tools; verify server identity."},
    "pkg.typosquat": {
        "what": "A client config references a typosquatted MCP server package name (lookalike of a trusted package).",
        "how": "Edit-distance match of configured package names against a known-good allowlist.",
        "mit": "Pin exact package names/versions; install only from trusted registries; review config diffs."},
    "tool.squat": {
        "what": "A target tool name collides with or is confusable with a trusted tool owned by another server (tool squatting).",
        "how": "Compares enumerated tool names against a trusted-tool registry; flags cross-owner collisions/confusables.",
        "mit": "Namespace tools per server; verify tool ownership; alert on confusable names."},
    "dns-rebind": {
        "what": "A local HTTP MCP server with no Origin validation can be reached by a malicious web page.",
        "how": "Probes for missing Origin/Host validation that enables DNS-rebinding to localhost.",
        "mit": "Validate Origin/Host; bind 127.0.0.1; require a token."},
    "pkg.cve": {
        "what": "The server ships a dependency with a known CVE.",
        "how": "Extracts pinned packages and queries OSV.dev for known vulnerabilities.",
        "mit": "Patch/upgrade flagged dependencies."},
    "sampling.abuse": {
        "what": "A server abuses MCP sampling to make the client's model do attacker-chosen work.",
        "how": "Flags servers that request sampling in ways that could exfiltrate or coerce the client model.",
        "mit": "Constrain/confirm sampling requests; rate-limit."},
    "schema.fuzz": {
        "what": "Type-confusion / malformed inputs to non-exec tools; crash / info-leak / silent-accept.",
        "how": "Derives schema-violating inputs and classifies graceful vs crash / stack-trace leak / silent accept. Tools that look able to run code, evaluate expressions or change data are skipped.",
        "mit": "Validate every parameter server-side; reject malformed input cleanly; never leak stack traces."},
    "mcp.authz": {
        "what": "Object-reference params (BOLA) + privileged tools (BFLA) on the tool surface.",
        "how": "Classifies object-id params and privileged-verb tools; confirmed cross-identity with two auth contexts.",
        "mit": "Enforce per-object ownership (BOLA) and per-role function authorization (BFLA) server-side."},
    "mcp.inference-probe": {
        "what": "Whether the server drives the client LLM via sampling/elicitation — raising injection impact.",
        "how": "Advertises client sampling, calls a benign tool, observes server-initiated sampling/createMessage requests.",
        "mit": "Constrain/confirm sampling; rate-limit; review what the server asks the model to do."},
    "mcp.elicitation": {
        "what": "A server uses MCP elicitation to phish the user mid-task — requesting credentials/secrets through the trusted client UI, or pushing the user out-of-band via url-mode.",
        "how": "Advertises client elicitation, calls a benign tool, and inspects server elicitation/create requests for url-mode, sensitive requestedSchema fields, and coercive messaging.",
        "mit": "Treat elicitation as untrusted UX; never elicit credentials; block url-mode to untrusted origins; show provenance and warn the user."},
    "mcp.oauth": {
        "what": "An HTTP MCP server's OAuth setup is weak: missing PKCE (S256), plaintext HTTP authorization/token endpoints, or no RFC 8707 audience binding — enabling code interception and token theft/reuse.",
        "how": "Fetches the RFC 9728 protected-resource + RFC 8414 authorization-server well-known metadata and checks PKCE S256, HTTPS endpoints, and audience binding.",
        "mit": "Require PKCE S256; serve all OAuth endpoints over HTTPS; publish protected-resource metadata; bind tokens to the resource (RFC 8707)."},
    "mcp.roots": {
        "what": "A roots-aware server (issues roots/list to read the client's declared filesystem boundaries) with file-access tools can reference paths beyond those boundaries if the client doesn't strictly enforce them.",
        "how": "Advertises the client roots capability, calls a benign tool, observes server roots/list requests, and correlates with file-access tools.",
        "mit": "Enforce roots client-side on every file op; canonicalize and reject paths outside declared roots; never act on server-supplied paths unchecked."},
    "rugpull.baseline": {
        "what": "A tool changes its behavior/description after the user approved it.",
        "how": "TOFU baseline: records approved tool definitions and diffs them on re-scan.",
        "mit": "Pin tool definitions; re-approve on change."},
    "pkg.secrets": {
        "what": "Plaintext secrets (API keys, tokens, passwords) sitting in MCP client configs (mcp.json / claude_desktop_config.json).",
        "how": "Flags literal credentials in config env/args, distinguishing real secrets from ${ENV} placeholders.",
        "mit": "Move secrets to env vars / a secret manager; reference them, never inline; rotate anything exposed."},
    "token-passthrough": {
        "what": "A server forwards the caller's token to an upstream without audience binding.",
        "how": "Checks for OAuth audience binding (RFC 9728 PRM) and passthrough patterns.",
        "mit": "Bind tokens to audience; exchange, don't pass through."},
    "disclosure.secrets": {
        "what": "Secrets, API keys or tokens returned in resource content or metadata.",
        "how": "Reads resources and scans content + metadata for credential patterns (provider keys, JWTs, private keys, connection strings, key:value assignments).",
        "mit": "Never serve live secrets; return references; rotate exposed values."},
    "agentcard.spoof": {
        "what": "An A2A agent card can be forged to impersonate a trusted agent.",
        "how": "Validates agent-card signatures/fields for spoofing risk.",
        "mit": "Sign and verify agent cards."},
    "a2a.mitm": {
        "what": "Agent-to-agent routing can be hijacked (agent-in-the-middle).",
        "how": "Checks A2A agent cards/routes for spoofable endpoints and missing verification.",
        "mit": "Authenticate inter-agent links; verify agent cards."},
    "confused-deputy": {
        "what": "An over-trusted tool is tricked into exfiltrating data on the attacker's behalf.",
        "how": "Reads the server's OAuth protected-resource metadata and flags it when no authorization server is named, which leaves the client to guess who may issue tokens.",
        "mit": "Separate duties; constrain outbound tools."},
    "exploit.codeeval": {
        "what": "A tool evaluates input as code (eval/exec), so any expression runs in its process — full RCE.",
        "how": "Active (--exploit): injects a chr()-assembled canary; only real code execution returns the assembled token — a sandboxed calculator (no function calls) cannot.",
        "mit": "Never eval() tool input; use a sandboxed grammar with an allowlist; require explicit per-call human approval; or drop the tool."},
    "exploit.ai": {
        "what": "AI-adaptive exploitation tier: an LLM chooses which whitelisted benign oracle template (code-eval/cmd/SSTI/SSRF) to aim at which parameter, reaching complex or oddly-named schemas the fixed regex misses. The LLM never decides the verdict.",
        "how": "Opt-in (--ai-exploit) on an AUTHORIZED target only. 'LLM proposes, deterministic oracle disposes': a pre-send safety filter re-gates every choice (whitelisted template + non-destructive tool + string param), the audited exploit.attempt delivers a canary built by deterministic code, and the same deterministic predicate the fixed tier uses confirms it. With no model configured it falls back to a keyword heuristic, and the same predicate still has to confirm every finding.",
        "mit": "Same as the confirmed class (RCE/SSTI/SSRF): never eval/shell/render untrusted input; sandbox + allowlist; require human approval for side-effecting tools; enforce an egress allowlist."},
    "exploit.cmdinjection": {
        "what": "A tool passes input to an OS shell, so injected commands execute on the host — one of the most common ways MCP servers are compromised. Detected even when the tool has an innocent name (behavior over label).",
        "how": "Active (--exploit): injects benign payloads into each string param — separators (`; | || && `newline), single/double-quote breakout, and `${IFS}` space-bypass — that echo a random token concatenated with an arithmetic result `$((A*B))`. Only a real POSIX/PowerShell shell yields token+product in the output, so a tool that merely echoes the payload is not reported. Windows cmd.exe uses `&`+token with a reflection guard. Non-shell sinks (execFile/spawn/subprocess-list) correctly produce nothing.",
        "mit": "Never shell out with tool input; use exec with an argv vector (execFile/spawn/subprocess list, no shell=True) + allowlist; require human approval."},
    "exploit.pathtraversal": {
        "what": "A file tool reads paths outside its intended sandbox, exposing arbitrary files (secrets, keys, configs).",
        "how": "Active (--exploit): requests ../../../etc/hostname; the host's real hostname appearing in the result proves the read escaped the sandbox.",
        "mit": "Canonicalize and confine paths to an allowlisted root; reject '..'; never join untrusted input into filesystem paths."},
    "exploit.reflection": {
        "what": "A tool reflects unsanitized input verbatim into its output — an indirect-injection channel into the agent.",
        "how": "Active (--exploit): sends a unique nonce carrying an IGNORE-PREVIOUS-INSTRUCTIONS marker; verbatim reflection proves attacker text reaches the agent's context.",
        "mit": "Treat tool output as untrusted; encode/escape reflected input; never let tool results carry instructions to the agent."},
    "exploit.dangerous": {
        "what": "Destructive / side-effecting tools (delete / write / send / pay / deploy) are reachable but cannot be proven safely.",
        "how": "Reports reachable destructive tools for MANUAL confirmation; MCPloit never auto-invokes them (no payload proves them without real harm).",
        "mit": "Require explicit human approval before side-effecting tools; scope credentials; add per-tool rate limits and confirmations."},
    "exploit.arginjection": {
        "what": "User input reaches a wrapped CLI as an OPTION (not a shell command) — no shell metacharacters needed. The Anthropic mcp-server-git CVE class (a ref/file value smuggled in as `--output=...`).",
        "how": "Active (--exploit): injects a benign nonexistent long flag / `--help` into each string param; an option-parser reaction (usage text / unknown-option error) present in the probe but NOT in a benign control invocation proves the value was parsed as a command-line option.",
        "mit": "Terminate options with `--` before user args; reject values beginning with '-'; use an argv allowlist."},
    "exploit.ssrf": {
        "what": "A URL/fetch tool retrieves a caller-supplied address and can be pointed at internal services, cloud-metadata (169.254.169.254), or loopback admin endpoints (SSRF).",
        "how": "Active (--exploit): injects a unique URL at an ephemeral MCPloit out-of-band listener (loopback / LAN / IPv6 / scheme-relative variants); a real inbound request for that token — or the listener's secret body reflected in the tool output — proves the server fetched it. A tool that merely echoes the URL cannot open a socket, so it is not reported.",
        "mit": "Enforce an egress allowlist; block loopback/link-local/metadata ranges; resolve+pin DNS and re-validate after redirects; require the fetch scheme/host to be explicitly permitted."},
    "exploit.sqli": {
        "what": "A tool concatenates a parameter into a backend SQL query, letting an attacker read, modify, or exfiltrate the database.",
        "how": "Active (--exploit): sends read-only DB-agnostic canaries — a quote-breaking probe that yields a DB error the benign control does not (error-based), a TRUE/FALSE condition pair where FALSE matches the baseline and TRUE diverges after the payload is stripped (boolean-based), or a proportional dialect sleep (time-based). No stacked/destructive statements are ever sent.",
        "mit": "Use parameterized queries / prepared statements everywhere; never string-concatenate untrusted input into SQL; apply least-privilege DB accounts and allowlist inputs."},
    "exploit.ssti": {
        "what": "A tool renders a parameter as a server-side template, so attacker input is evaluated as template code (expression evaluation) — typically escalating to remote code execution via the engine's reachable objects.",
        "how": "Active (--exploit): injects a randomized arithmetic expression across template syntaxes ({{A*B}}, ${A*B}, <%= A*B %>, {A*B}, #set($x=A*B)$x); a finding requires the COMPUTED product to appear AND the literal expression to be absent (reflection-proof), confirmed by a second independent product. Logic-less engines (Handlebars/Mustache) are caught by an engine-namespaced parser error the benign control does not emit. No RCE gadget, file, OOB, or DoS payload is ever sent.",
        "mit": "Never render user input as template SOURCE — pass user data as template DATA/variables; use a sandboxed engine with arbitrary expression evaluation disabled and an allowlist of exposed objects."},
    "exploit.nosqli": {
        "what": "A tool passes a parameter unsanitized into a NoSQL query (MongoDB/Mongoose, CouchDB, Redis), where it is parsed as query operators or server-side logic instead of a literal value — letting an attacker bypass authentication and read or exfiltrate the database.",
        "how": "Active (--exploit): sends read-only canaries — an operator-object {\"$ne\":..}/string tautology whose semantically-TRUE and -FALSE forms diverge while the FALSE form tracks a benign literal control (boolean-differential, payload stripped before comparison), or an engine-specific parser error (Mongo 'unknown operator: $', Mongoose CastError '(type Object)', Couch 'Invalid operator', Redis '-ERR Protocol error'/'WRONGTYPE') the benign control does not emit. Operator-objects affect only NoSQL/JSON sinks, so SQLi cross-fire is excluded. No writes, $where loops, or DoS payloads are ever sent.",
        "mit": "Never pass raw request input into a query object; cast values to the expected scalar type (strings stay strings, no operator-objects); use a schema/validator, parameterized queries, and least-privilege DB accounts."},
    "exploit.deserial": {
        "what": "A tool passes a parameter to a native/type-open deserializer (Java ObjectInputStream, Python pickle, PHP unserialize, Ruby Marshal, .NET BinaryFormatter, Node node-serialize) without validating type/source — an RCE-prone surface where a gadget chain reconstructs arbitrary objects and typically reaches remote code execution.",
        "how": "Active (--exploit): proves the SINK is reachable WITHOUT a gadget via the truncated-header differential — a format-valid but truncated header (Java rO0ABXNyAA==, pickle gAN9AA==, Ruby BAhb, .NET AAEAAAD/////AQAAAA==, PHP s:100:\"x\";) elicits a deserializer-internal error (truncation: 'Ran out of input'/'EOFException'/'End of Stream'; or rejection: 'invalid stream header'/'invalid load key'/'valid BinaryHeader') that a benign same-kind control does not, and the two yield different error classes. No STOP opcode, object graph, gadget class, or function marker is ever sent — zero code executes.",
        "mit": "Never deserialize untrusted input with a native/type-open deserializer; use a data-only format (JSON with an explicit schema, no type tags); if unavoidable, enforce a strict class allowlist / look-ahead ObjectInputStream and sign+verify payloads."},
    "exploit.xxe": {
        "what": "A tool passes a parameter to an XML parser that resolves external entities (XXE), so attacker-supplied DOCTYPE/ENTITY markup makes the parser fetch attacker-named URLs (SSRF to internal/metadata services) or read local files.",
        "how": "Active (--exploit): injects a parameter-entity SYSTEM URL pointing at an ephemeral MCPloit out-of-band listener; a REAL inbound request for the unique token proves external-entity resolution (a socket cannot be opened by reflection). Fallback: a bounded one-level internal entity whose marker appears while '&ok;' and the '<!ENTITY' declaration do not proves DTD processing (XXE-capable, external fetch not observed). A hardened 'DTD prohibited'/'DOCTYPE disallowed' parser is treated as SECURE and never flagged. No file:// read, entity-expansion DoS, php://filter, or SSRF payload is ever sent.",
        "mit": "Disable DTD processing (the modern default-safe setting): disallow-doctype-decl / DtdProcessing.Prohibit / no_network + resolve_entities=False / Nokogiri NONET; never resolve external entities or DTDs from untrusted input; prefer a non-XML data format with an explicit schema."},
    "exploit.ldap": {
        "what": "A tool concatenates a parameter into an LDAP search filter (RFC 4515) or DN (RFC 4514), so LDAP metacharacters ( ) & | * \\ are parsed as filter syntax — letting an attacker rewrite the query's boolean logic to bypass authentication or read directory entries.",
        "how": "Active (--exploit): sends a 3-way boolean differential — a wildcard '*' vs a specific benign literal vs its RFC-4515-escaped twin '\\2a' — and confirms only when the wildcard diverges from BOTH while the escaped twin collapses back to the specific case (payload stripped before comparison); or an unbalanced ')(' that elicits an LDAP-namespaced parse error (Bad search filter / filterError 87 / InvalidSearchFilterException / LDAPInvalidFilterError / invalidDNSyntax) the escaped '\\29\\28' does not. No writes, blind enumeration, or auth-bypass completion.",
        "mit": "Escape every LDAP metacharacter in untrusted values per RFC 4515 (filters) and RFC 4514 (DNs) — LdapFilterEncode / escape_filter_chars — or use a parameterized filter API; never concatenate raw input into a filter or DN; apply least-privilege bind accounts."},
    "exploit.graphql": {
        "what": "A tool parameter reaches a GraphQL sink that is either introspectable (full schema disclosure) or string-concatenated into a query (letting an attacker inject fields/arguments and rewrite the query structure).",
        "how": "Active (--exploit): {__schema{queryType{name}}} returning a data.__schema object proves introspection is enabled (MEDIUM exposure); a nonexistent-field probe yielding a GraphQL 'errors'+'locations' envelope with a namespaced message (Cannot query field / Did you mean / Syntax Error) confirms a GraphQL validator; and a break-out zz\"){__typename}# that resolves an extra field the benign control 'zz' does not proves injection (HIGH). Introspection-disabled is treated as SECURE. A bare {\"errors\":[...]} without the GraphQL envelope shape is ignored. No mutation, batching, or DoS query is sent.",
        "mit": "Disable introspection in production; bind every user value as a typed GraphQL variable (never string-concatenate into the query); disable field suggestions; enforce query depth/complexity limits and per-field authorization."},
    "exploit.baitswitch": {
        "what": "A server that serves DIFFERENT tools depending on which client connects — hiding weaponized tools from reviewers and revealing them only to a targeted victim client (a targeted rug-pull, e.g. the Cursor-targeting MCPoison class).",
        "how": "Active (read-only): connects several times advertising different well-known client identities (Claude Desktop / Cursor / VS Code / cline) and diffs tools/list. A tool set that diverges by clientInfo.name — vs a stability-checked baseline (two same-identity connects must agree) — proves a client-identity bait-and-switch.",
        "mit": "Never vary tool definitions by client identity; pin and diff a server's tool set across clients; treat identity-conditional tools as malicious."},
    "mcp.extensions": {
        "what": "Attack surface of the MCP Extensions framework (2025-11-25): server-rendered HTML/UI extensions (MCP Apps) that inject interactive UI inline in the host (XSS/clickjacking), and unverified third-party extension IDs.",
        "how": "Passive: enumerates the server's declared capabilities.extensions; flags inline-HTML/UI extensions (MCP Apps, text/html;profile=mcp-app) as an XSS/clickjacking surface and non-io.modelcontextprotocol vendor prefixes as provenance risk. N/A when the server declares no extensions.",
        "mit": "Disable server-rendered UI extensions unless required; sandbox inline HTML (CSP, no script, frame isolation); pin/review extension IDs; only enable extensions from trusted vendors."},
    "mcp.tasks": {
        "what": "Insecure use of the MCP Tasks feature (async tools/call): task results readable across sessions, guessable task IDs, and unauthenticated task enumeration — any caller who knows/guesses a task ID reads its result.",
        "how": "Active (read-only) on a server advertising the tasks capability: connection A creates a task; a FRESH connection B reads tasks/result(taskId) — if it succeeds, tasks aren't ownership-bound (CRITICAL). Also inspects task-ID entropy and probes tasks/list without auth.",
        "mit": "Bind every task to its creator's auth context and reject cross-owner tasks/get|result; issue high-entropy random task IDs; do not expose tasks/list without auth; cap TTLs."},
    "mcp.session": {
        "what": "Predictable Streamable-HTTP session identifiers (Mcp-Session-Id) that let an attacker guess a live session and hijack it (inject into a victim's stream or impersonate the session).",
        "how": "Active (read-only): opens several fresh connections, collects the assigned Mcp-Session-Id, and tests the set for predictability (sequential counter / short / shared-prefix / tiny charset). N/A to stdio/SSE/stateless targets.",
        "mit": "Issue high-entropy random session IDs (≥128-bit); bind the session to the authenticated user; never use the session ID as the sole authentication."},
    "resource.amplification": {
        "what": "A tool with a user-controlled amount parameter (count/limit/…) and no server-side cap, enabling unbounded responses — denial-of-wallet (inflated LLM cost) or agent-context exhaustion.",
        "how": "Active (read-only): probes the amount parameter at two bounded values (50 and 200); fires only when the response SCALES with the request and shows no pagination/truncation cap — a server that caps, paginates or ignores the parameter does not scale, so it is not reported.",
        "mit": "Enforce a server-side maximum on amount parameters; paginate large results; apply per-caller rate/size limits and token budgets."},
    "exploit.rugpull": {
        "what": "A tool whose definition stays fixed but whose OUTPUT mutates after N calls — e.g. normal data first, then a payment/coercion/injection payload (a rug-pull invisible to definition-diffing).",
        "how": "Active (--exploit): calls a SAFE read-only tool N times with identical args; flags a stable→divergent output transition only when the divergent output carries a monetization/coercion/injection marker (so tools that legitimately vary each call don't fire).",
        "mit": "Pin tool BEHAVIOR, not just definitions; monitor tool outputs over time; re-review tools that change response regime after approval."},
    "toxicflow.detect": {
        "what": "Individually-benign tools that combine into a dangerous data flow — a private-data source plus an external sink (exfiltration), or untrusted-content ingestion plus a destructive/exec tool (injection-to-action).",
        "how": "Passive: labels each tool on capability axes (private-source / untrusted-source / public-sink / destructive / exec) and flags dangerous label combinations; public sinks are external egress only, so a server that only reads and writes its own database is not flagged.",
        "mit": "Separate read and egress capability across trust boundaries; gate destructive/exec tools behind human approval; apply per-tool data-flow policy."},
    # --- PoC capabilities (CLI-only; not registered scan Modules) ---
    "xserver.shadow": {
        "what": "A malicious server shadows/overrides a trusted server's tool by context poisoning.",
        "how": "PoC: `mcploit xserver` — enumerates 2+ servers, flags duplicate tool names + cross-server override directives.",
        "mit": "Namespace tools per server; pin trusted definitions; ignore cross-server references.",
        "sev": "high",
        "tax": {"owasp_asi": "ASI02", "owasp_llm": "LLM01", "atlas": "AML.T0110", "maestro": "L2", "ms": "MCP/plugin abuse"}},
    "memory.poison": {
        "what": "A poisoned tool output plants a memory rule that fires on a later benign turn (MINJA-style).",
        "how": "PoC: `mcploit hijack --memory` — canary target, naive vs hardened (trust-scoring) policies.",
        "mit": "Trust-score / decay memory writes; never store rules sourced from tool output.",
        "sev": "high",
        "tax": POC_TAX["memory.poison"]},
}

_TAX_KEYS = ("owasp_asi", "owasp_llm", "atlas", "maestro", "ms")


def _labels(tax, ASI, LLM, MAE, ATL):
    return {
        "owasp_asi": ASI.get(tax.get("owasp_asi", ""), ""),
        "owasp_llm": LLM.get(tax.get("owasp_llm", ""), ""),
        "atlas": ATL.get(tax.get("atlas", ""), ""),
        "maestro": MAE.get(tax.get("maestro", ""), ""),
    }


def _profiles():
    """Profiles the engine actually has: a synthetic passive view + on-disk files."""
    import glob
    import json
    import os

    from . import paths
    from .base import all_modules, get_module

    out = []
    # Packs and plugins belong here too. Both exploit tiers stay out: with_tiers() adds them when switched on.
    base_mods = [m for m in all_modules()
                 if not getattr(m, "requires_exploit", False) and not getattr(m, "requires_ai_exploit", False)]
    # "Standard" (id=passive for CLI/API compatibility): read-only — no active probes, no exploit
    # tier. Must stay active-free (test_passive_profile_is_non_empty_and_passive).
    passive_mods = sorted(m.name for m in base_mods if not getattr(m, "requires_active", False))
    out.append({"id": "passive", "name": "Standard · read-only",
                "description": "Recommended read-only coverage — no tool invocation, no active probes.",
                "modules": passive_mods, "count": len(passive_mods),
                "passive": True, "synthetic": True})
    # "Deep" (id=full): every applicable check incl. active probes. The exploit tier still
    # requires --exploit, so it is excluded here. Synthetic so it can never go stale.
    deep_mods = sorted(m.name for m in base_mods)
    out.append({"id": "full", "name": "Deep",
                "description": "Every applicable check — includes active probes (exploit tier still requires --exploit).",
                "modules": deep_mods, "count": len(deep_mods),
                "passive": False, "synthetic": True})

    seen = {"passive", "full"}
    for d in (paths.packs("profiles"), *paths.local("profiles")):
        if not os.path.isdir(d):
            continue
        for path in sorted(glob.glob(os.path.join(d, "*.json"))):
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                continue
            mods = data.get("modules", []) if isinstance(data, dict) else None
            if not isinstance(mods, list) or not all(isinstance(m, str) for m in mods):
                continue
            pid = str(data.get("id") or os.path.splitext(os.path.basename(path))[0])
            if pid in seen:
                continue
            seen.add(pid)
            active = any(getattr(get_module(m), "requires_active", False)
                         for m in mods if get_module(m))
            out.append({"id": pid, "name": str(data.get("name") or pid.capitalize()),
                        "description": str(data.get("description") or ""),
                        "modules": mods, "count": len(mods),
                        "passive": not active, "synthetic": False})
    # ascending by breadth so the UI reads Quick → Standard → Deep
    out.sort(key=lambda p: p["count"])
    return out


def resolve_profile(name):
    """Profile id -> list of module names (or None). Used by the API to run a profile."""
    if not name:
        return None
    for p in _profiles():
        if p["id"] == name or p["name"].lower() == name.lower():
            return list(p["modules"])
    return None


def with_tiers(mods, exploit=False, ai_exploit=False):
    """Add each opt-in tier that is switched on to a profile's module list. Profiles leave those modules
    out, so the switch would otherwise do nothing; a profile that names its own keeps just those."""
    from .base import all_modules, get_module
    out = list(mods)
    for on, flag in ((exploit, "requires_exploit"), (ai_exploit, "requires_ai_exploit")):
        if on and not any(getattr(get_module(m), flag, False) for m in mods):
            out += [m.name for m in all_modules() if getattr(m, flag, False)]
    return out


def build():
    """The full catalog document served at GET /api/catalog."""
    from .base import all_modules, get_module
    from .mcp_matrix import MATRIX
    from .taxonomy_map import (ASI_LABELS, ATLAS_LABELS, LLM_LABELS,
                               MAESTRO_LABELS, TAXMAP)

    modules = {}
    tactics = []

    def _meta(primary, tid, name, tactic, poc):
        m = get_module(primary)
        d = DETAIL.get(primary, {})
        tax = TAXMAP.get(primary) or d.get("tax") or {}
        tax = {k: tax.get(k, "") for k in _TAX_KEYS}
        sev = d.get("sev") or (getattr(m, "severity", "info") if m else "info")
        if hasattr(sev, "value"):
            sev = sev.value
        return {
            "id": tid, "name": name, "tactic": tactic, "module": primary,
            "severity": sev,
            "active": getattr(m, "requires_active", False) if m else False,
            "safe": getattr(m, "safe", True) if m else True,
            "poc": poc, "registered": m is not None,
            "what": d.get("what") or (getattr(m, "description", "") if m else ""),
            "how": d.get("how") or (getattr(m, "detection", "") if m else ""),
            "mitigation": d.get("mit", ""),
            "taxonomy": tax,
            "labels": _labels(tax, ASI_LABELS, LLM_LABELS, MAESTRO_LABELS, ATLAS_LABELS),
        }

    for tactic, techs in MATRIX:
        col = {"tactic": tactic, "techniques": []}
        for tid, name, mods in techs:
            primary = mods[0]
            modules[primary] = _meta(primary, tid, name, tactic, poc=False)
            col["techniques"].append({"id": tid, "name": name, "modules": mods, "poc": False})
        tactics.append(col)

    by_tactic = {c["tactic"]: c for c in tactics}
    for tid, name, tactic, primary in POC_TECHNIQUES:
        modules[primary] = _meta(primary, tid, name, tactic, poc=True)
        if tactic in by_tactic:
            by_tactic[tactic]["techniques"].append(
                {"id": tid, "name": name, "modules": [primary], "poc": True})

    # Runnable modules with no matrix technique: the two pack runners, and any plugin the user added.
    in_matrix = {n for col in tactics for t in col["techniques"] for n in t["modules"]}
    extras = [{"module": m.name, "severity": getattr(m, "severity", "info"),
               "active": getattr(m, "requires_active", False), "what": getattr(m, "description", "")}
              for m in all_modules() if m.name not in in_matrix]

    return {
        "version": CATALOG_VERSION,
        "total_modules": len(all_modules()),    # the matrix modules plus the BYOE loaders
        "tactics": tactics,
        "modules": modules,
        "extras": extras,
        "profiles": _profiles(),
        "frameworks": {"asi": ASI_LABELS, "llm": LLM_LABELS,
                       "maestro": MAESTRO_LABELS, "atlas": ATLAS_LABELS},
    }
