"""The twelve ShipGuard rules.

Each rule takes a loaded Project and returns findings. Rules only read files:
nothing here runs, imports or installs anything from the app being scanned.
"""

from __future__ import annotations

import base64
import json
import re

from .model import Finding, RuleMeta

CODE_EXTS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".py", ".go", ".rb", ".php", ".java", ".kt",
}

RULE_META: dict[str, RuleMeta] = {
    "SHIP-001": RuleMeta(
        "SHIP-001",
        "Supabase service_role key reachable from the browser",
        "exposure",
        ("T1552.001", "T1078"),
        "Keep the service_role key in server-only code and a server-only variable "
        "(no NEXT_PUBLIC_/VITE_/REACT_APP_ prefix). Rotate it: a key that reached a "
        "browser bundle is public, and rotating is the only undo.",
    ),
    "SHIP-002": RuleMeta(
        "SHIP-002",
        "Secret API key shipped in a public variable or committed in source",
        "exposure",
        ("T1552.001", "T1567"),
        "Move the key server-side behind a route handler, read it from a server-only "
        "variable, and rotate anything that was public. Publishable keys (Stripe pk_, "
        "Supabase anon) are the exception.",
    ),
    "SHIP-003": RuleMeta(
        "SHIP-003",
        "Table created without row level security",
        "data",
        ("T1078", "T1530"),
        "Add `alter table <schema>.<table> enable row level security;` and write the "
        "policies the app actually needs. RLS on with no policy denies every client "
        "request, which is the safe default.",
        fix_id="FIX-RLS",
    ),
    "SHIP-004": RuleMeta(
        "SHIP-004",
        "Row level security policy that allows everything",
        "data",
        ("T1530", "T1078"),
        "Replace `using (true)` with an ownership predicate such as "
        "`using (auth.uid() = user_id)` and add `with check` on writes.",
    ),
    "SHIP-005": RuleMeta(
        "SHIP-005",
        "Storage bucket created as public",
        "data",
        ("T1530",),
        "Create the bucket private and serve files through signed URLs, or through a "
        "route that checks the session first.",
    ),
    "SHIP-006": RuleMeta(
        "SHIP-006",
        "API route with no authentication check",
        "entry",
        ("T1190", "T1078"),
        "Resolve the caller before touching data: `supabase.auth.getUser()` or the "
        "framework's session helper, then return 401 when there is no user. Do it "
        "inside the handler, not in a client component.",
    ),
    "SHIP-007": RuleMeta(
        "SHIP-007",
        "Wildcard CORS",
        "entry",
        ("T1190", "T1550.001"),
        "Allow the origins you deploy, not `*`. With `credentials: true`, `*` is "
        "either ignored by the browser or, when reflected, an open door for any site.",
    ),
    "SHIP-008": RuleMeta(
        "SHIP-008",
        "Authentication enforced only in the browser",
        "auth",
        ("T1078", "T1190"),
        "Redirecting on the client hides a page; it does not protect the data the "
        "page fetches. Check the session on the server and return only the rows the "
        "caller owns.",
    ),
    "SHIP-009": RuleMeta(
        "SHIP-009",
        "SQL built by string interpolation",
        "entry",
        ("T1190",),
        "Use parameterised queries: `query('select * from t where id = $1', [id])`. "
        "Interpolation is how a search box becomes a database dump.",
    ),
    "SHIP-010": RuleMeta(
        "SHIP-010",
        "Firebase rules open to everyone",
        "config",
        ("T1530", "T1078"),
        "Deny by default and open paths per collection with an auth predicate "
        "(`request.auth != null && request.auth.uid == userId`).",
        fix_id="FIX-FIREBASE",
    ),
    "SHIP-011": RuleMeta(
        "SHIP-011",
        "Environment file in the repo with no gitignore rule",
        "config",
        ("T1552.001", "T1213"),
        "Add `.env*` to .gitignore, keep `.env.example` with empty values, and "
        "rotate anything that was committed: git history keeps it.",
        fix_id="FIX-GITIGNORE",
    ),
    "SHIP-012": RuleMeta(
        "SHIP-012",
        "Hardcoded auth bypass or default credential",
        "auth",
        ("T1078.001", "T1110.001"),
        "Delete the bypass, compare against a real user record, and never take a "
        "role or a user id from the request body, query or a header.",
    ),
}

RULES_FUNCS: list = []


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _mask(value: str, keep: int = 8) -> str:
    return f"{value[:keep]}... ({len(value)} chars, masked)"


def _make(rule_id, path, line, score, evidence, detail, dedupe=None) -> Finding:
    meta = RULE_META[rule_id]
    return Finding(
        rule_id=rule_id,
        title=meta.title,
        stage=meta.stage,
        score=max(0, min(100, int(score))),
        path=path,
        line=line,
        evidence=evidence,
        detail=detail,
        mitre=meta.mitre,
        remediation=meta.remediation,
        fix_id=meta.fix_id,
        context={"dedupe": dedupe},
    )


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """One finding per exposed thing, with every place it appears."""
    kept: list[Finding] = []
    index: dict[tuple, Finding] = {}
    for f in findings:
        key = f.context.get("dedupe")
        if key is None:
            kept.append(f)
            continue
        gk = (f.rule_id, key)
        loc = f"{f.path}:{f.line}"
        if gk in index:
            first = index[gk]
            first.score = max(first.score, f.score)
            locs = first.context.setdefault("locations", [])
            if loc not in locs:
                locs.append(loc)
            continue
        f.context["locations"] = [loc]
        index[gk] = f
        kept.append(f)
    return kept


def _strip_comment_lines(text: str) -> str:
    """Drop whole-line and block comments, keep line numbers intact."""
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("#"):
            out.append("")
        else:
            out.append(line)
    return "\n".join(out)


def _env_files_are_ignored(project) -> bool:
    """A gitignored .env is the correct place for a real key, not a finding."""
    return gitignore_covers_env(project.files.get(".gitignore"))


CLIENT_PREFIXES = (
    "app/", "src/app/", "pages/", "src/pages/", "components/", "src/components/",
    "lib/", "src/lib/", "src/", "public/", "assets/", "static/", "hooks/",
)


def _is_clientish(path: str, text: str) -> bool:
    head = text[:600]
    if "'use client'" in head or '"use client"' in head:
        return True
    return path.startswith(CLIENT_PREFIXES)


# --------------------------------------------------------------------------
# SHIP-001  Supabase service_role key
# --------------------------------------------------------------------------

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
PUBLIC_ENV_RE = re.compile(
    r"\b((?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)[A-Z0-9_]{2,})\b"
)
SERVICE_WORDS = ("SERVICE_ROLE", "SERVICE_KEY", "SUPABASE_SECRET", "SUPABASE_SERVICE")


def jwt_role(token: str):
    """Return the role claim of a JWT, or None. No verification, no network."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(payload.encode()))
    except Exception:
        return None
    if isinstance(data, dict):
        return data.get("role")
    return None


def rule_service_key(project) -> list[Finding]:
    out = []
    env_ignored = _env_files_are_ignored(project)
    for path, text in project.all_files():
        if env_ignored and path in project.env_files:
            continue
        for m in JWT_RE.finditer(text):
            token = m.group(0)
            if jwt_role(token) == "service_role":
                out.append(_make(
                    "SHIP-001", path, _line_of(text, m.start()), 100,
                    f"JWT with role=service_role, {_mask(token)}",
                    "This is the Supabase key that ignores row level security. If it "
                    "is in a file the bundler touches it ships to every visitor, and "
                    "with it every table. The anon key beside it is public by design; "
                    "this one never is.",
                    dedupe=f"jwt:{token[-16:]}",
                ))
        for m in PUBLIC_ENV_RE.finditer(text):
            name = m.group(1)
            if any(word in name for word in SERVICE_WORDS):
                out.append(_make(
                    "SHIP-001", path, _line_of(text, m.start()), 95,
                    f"public variable {name}",
                    "A NEXT_PUBLIC_/VITE_/REACT_APP_ variable is compiled into the "
                    "JavaScript every visitor downloads. Naming the service_role key "
                    "that way hands the whole database to the browser.",
                    dedupe=f"env:{name}",
                ))
    return out


# --------------------------------------------------------------------------
# SHIP-002  other secrets in public variables or committed in source
# --------------------------------------------------------------------------

LITERAL_SECRETS = (
    (re.compile(r"\bsk_live_[0-9A-Za-z]{16,}"), "Stripe live secret key"),
    (re.compile(r"\bsk-proj-[0-9A-Za-z_-]{20,}"), "OpenAI project key"),
    (re.compile(r"\bsk-ant-[0-9A-Za-z_-]{20,}"), "Anthropic API key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bghp_[0-9A-Za-z]{30,}"), "GitHub personal access token"),
    (re.compile(r"\bgithub_pat_[0-9A-Za-z_]{30,}"), "GitHub fine-grained token"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"), "Slack token"),
    (re.compile(r"\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}"), "SendGrid API key"),
)

VENDOR_WORDS = (
    "STRIPE_SECRET", "OPENAI", "ANTHROPIC", "TWILIO", "SENDGRID", "AWS_SECRET",
    "AWS_ACCESS_KEY", "DATABASE_URL", "DB_PASSWORD", "RESEND", "CLERK_SECRET",
    "GITHUB_TOKEN", "PRIVATE_KEY", "SIGNING_KEY", "JWT_SECRET", "SESSION_SECRET",
    "ADMIN_KEY", "MASTER_KEY", "MAPBOX_SECRET", "GOOGLE_PRIVATE", "FIREBASE_ADMIN",
    "SMTP_PASSWORD", "ENCRYPTION_KEY", "OPENAI_API",
)

PLACEHOLDER_RE = re.compile(
    r"^(?:|your[_-].*|<.*>|x{3,}|changeme.*|replace.*|example.*|dummy.*|test.*|"
    r"todo.*|none|null|\.\.\.|sk_test_.*)$",
    re.I,
)

ENV_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def _env_pairs(text: str):
    for i, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = ENV_LINE_RE.match(line)
        if not m:
            continue
        value = m.group(2).strip().strip("'\"")
        yield m.group(1), value, i


def rule_public_secrets(project) -> list[Finding]:
    out = []
    # 1. public-prefixed variables holding a vendor secret, declared in env files
    for path, text in project.env_files.items():
        for name, value, line in _env_pairs(text):
            if not PUBLIC_ENV_RE.fullmatch(name):
                continue
            if not any(word in name for word in VENDOR_WORDS):
                continue
            if PLACEHOLDER_RE.match(value):
                continue
            out.append(_make(
                "SHIP-002", path, line, 92,
                f"public variable {name} holds a {len(value)}-character value",
                "Any variable with a public prefix is inlined into the browser "
                "bundle at build time. This one is a server-side credential, so "
                "every visitor who opens devtools has it.",
                dedupe=f"env:{name}",
            ))
    # 2. the same variable referenced in code
    for path, text in project.files.items():
        if not path.endswith(tuple(CODE_EXTS)):
            continue
        for m in PUBLIC_ENV_RE.finditer(text):
            name = m.group(1)
            if not any(word in name for word in VENDOR_WORDS):
                continue
            if any(word in name for word in SERVICE_WORDS):
                continue  # SHIP-001 owns the Supabase service key
            out.append(_make(
                "SHIP-002", path, _line_of(text, m.start()), 85,
                f"public variable {name} read in source",
                "A public-prefixed variable is compiled into client JavaScript. A "
                "server credential read this way is readable by anyone with the page.",
                dedupe=f"env:{name}",
            ))
    # 3. live-looking key literals committed in source
    env_ignored = _env_files_are_ignored(project)
    for path, text in project.all_files():
        if env_ignored and path in project.env_files:
            continue
        if not (path.endswith(tuple(CODE_EXTS)) or path in project.env_files):
            continue
        clientish = _is_clientish(path, text)
        for pattern, label in LITERAL_SECRETS:
            for m in pattern.finditer(text):
                value = m.group(0)
                out.append(_make(
                    "SHIP-002", path, _line_of(text, m.start()), 92 if clientish else 80,
                    f"{label}: {_mask(value)}",
                    "A key is written into source. In a file the bundler includes it "
                    "is public; anywhere else it is still in git, so treat it as "
                    "leaked and rotate it.",
                    dedupe=f"lit:{value[-12:]}",
                ))
    return out


# --------------------------------------------------------------------------
# SHIP-003  tables created without row level security
# --------------------------------------------------------------------------

CREATE_TABLE_RE = re.compile(
    r"create\s+table\s+(?:if\s+not\s+exists\s+)?([A-Za-z0-9_.\"`\[\]]+)", re.I
)
ENABLE_RLS_RE = re.compile(
    r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([A-Za-z0-9_.\"`\[\]]+)\s+"
    r"enable\s+row\s+level\s+security",
    re.I,
)


def _norm_table(name: str) -> str:
    for ch in '"`[]':
        name = name.replace(ch, "")
    return name.split(".")[-1].lower()


def rule_rls_disabled(project) -> list[Finding]:
    sql_files = list(project.sql_files())
    if not sql_files:
        return []
    enabled = set()
    for _path, text in sql_files:
        for m in ENABLE_RLS_RE.finditer(text):
            enabled.add(_norm_table(m.group(1)))
    out = []
    for path, text in sql_files:
        for m in CREATE_TABLE_RE.finditer(text):
            table = _norm_table(m.group(1))
            if table in enabled:
                continue
            finding = _make(
                "SHIP-003", path, _line_of(text, m.start()), 78,
                f"table {table} created, no enable row level security anywhere",
                f"Nothing in the migrations turns RLS on for {table}. The anon key "
                f"ships to every browser, so PostgREST answers "
                f"/rest/v1/{table}?select=* with the whole table. This is the "
                f"default Supabase setup an AI assistant will happily generate.",
            )
            finding.context["table"] = table
            out.append(finding)
    return out


# --------------------------------------------------------------------------
# SHIP-004  policies that allow everything
# --------------------------------------------------------------------------

POLICY_RE = re.compile(
    r"create\s+policy\s+(?:\"([^\"]+)\"|'([^']+)'|([A-Za-z0-9_]+))\s+on\s+"
    r"([A-Za-z0-9_.\"`]+)([^;]*);",
    re.I | re.S,
)
TRUE_PREDICATE_RE = re.compile(r"(?:using|with\s+check)\s*\(\s*true\s*\)", re.I)
POLICY_CMD_RE = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.I)


def rule_permissive_policies(project) -> list[Finding]:
    out = []
    for path, text in project.sql_files():
        for m in POLICY_RE.finditer(text):
            name = (m.group(1) or m.group(2) or m.group(3) or "policy").strip()
            table = _norm_table(m.group(4))
            body = m.group(5)
            if not TRUE_PREDICATE_RE.search(body):
                continue
            cmd_m = POLICY_CMD_RE.search(body)
            cmd = (cmd_m.group(1) if cmd_m else "all").lower()
            score = 45 if cmd == "select" else 82
            detail = (
                f"Policy {name!r} on {table} matches every row for every caller."
                if cmd != "select" else
                f"Policy {name!r} on {table} lets anyone read every row. Fine for a "
                f"catalogue table, fatal if the table has a user_id column."
            )
            out.append(_make(
                "SHIP-004", path, _line_of(text, m.start()), score,
                f"policy {name!r} on {table}: {cmd} using (true)",
                detail,
            ))
    return out


# --------------------------------------------------------------------------
# SHIP-005  public storage bucket
# --------------------------------------------------------------------------

BUCKET_RE = re.compile(
    r"insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*\(([^;]*)\)\s*;",
    re.I | re.S,
)


def _split_sql_list(text: str) -> list[str]:
    parts, cur, quote = [], [], None
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch == ",":
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def rule_public_bucket(project) -> list[Finding]:
    out = []
    for path, text in project.sql_files():
        for m in BUCKET_RE.finditer(text):
            cols = [c.strip().strip('"').lower() for c in _split_sql_list(m.group(1))]
            vals = [v.strip().lower() for v in _split_sql_list(m.group(2))]
            if "public" not in cols:
                continue
            idx = cols.index("public")
            if idx >= len(vals) or vals[idx] not in ("true", "'true'"):
                continue
            bucket = vals[0].strip("'\"") if vals else "unknown"
            out.append(_make(
                "SHIP-005", path, _line_of(text, m.start()), 55,
                f"bucket {bucket} created with public = true",
                "A public bucket serves every object to anyone with the URL, no "
                "session needed. Uploaded invoices, IDs and avatars end up indexed "
                "and shareable.",
            ))
    return out


# --------------------------------------------------------------------------
# SHIP-006  API routes with no authentication
# --------------------------------------------------------------------------

ROUTE_PATH_RE = re.compile(
    r"(?:^|/)(?:src/)?app/.+/route\.(?:ts|tsx|js|jsx|mjs)$"
    r"|(?:^|/)(?:src/)?pages/api/.+\.(?:ts|tsx|js|jsx|mjs)$"
)
HANDLER_RE = re.compile(
    r"export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b"
    r"|export\s+default\s+(?:async\s+)?function\b"
    r"|export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*="
    r"|app\.(?:get|post|put|patch|delete)\s*\("
    r"|router\.(?:get|post|put|patch|delete)\s*\("
)
AUTH_SIGNALS = (
    "getuser(", "getsession(", "getserversession", "auth()", "requireauth",
    "requireuser", "requirelogin", "verifytoken", "verifyjwt", "jwt.verify",
    "checkauth", "isauthorized", "authorize(", "withauth(", "currentuser(",
    "x-api-key", "api_key", "authorization", "clerk", "supabase.auth",
    "session?.user", "session.user", "gettoken(", "protectedroute",
)
DATA_WRITE = (".insert(", ".update(", ".delete(", ".upsert(", ".rpc(",
              "create(", ".create(", "db.run(", ".remove(", ".save(")
DATA_READ = (".select(", ".from(", "findmany(", "findunique(", "fetch(", "axios.",
             "query(", "execute(")


def _is_route_file(path: str, text: str) -> bool:
    if ROUTE_PATH_RE.search(path):
        return True
    if not path.endswith(tuple(CODE_EXTS)):
        return False
    if not HANDLER_RE.search(text):
        return False
    lowered = path.lower()
    return any(word in lowered for word in ("api", "server", "route", "handler"))


def rule_unauthenticated_route(project) -> list[Finding]:
    out = []
    for path, text in project.files.items():
        if not _is_route_file(path, text):
            continue
        code = _strip_comment_lines(text).lower()
        if any(signal in code for signal in AUTH_SIGNALS):
            continue
        writes = any(signal in code for signal in DATA_WRITE)
        reads = any(signal in code for signal in DATA_READ)
        if not (writes or reads):
            continue
        score = 80 if writes else 55
        verb = "writes data" if writes else "reads data"
        handler = HANDLER_RE.search(text)
        line = _line_of(text, handler.start()) if handler else 1
        out.append(_make(
            "SHIP-006", path, line, score,
            f"route handler {verb} with no auth check",
            "Nothing in this handler establishes who is calling: no session read, no "
            "token check, no key. Every request that reaches it runs with the "
            "project's database permissions. AI assistants generate this shape "
            "constantly, because the happy path works without it.",
        ))
    return out


# --------------------------------------------------------------------------
# SHIP-007  wildcard CORS
# --------------------------------------------------------------------------

ACAO_STAR_RE = re.compile(
    r"""access-control-allow-origin['"]?\s*[,:=]\s*['"]\*['"]""", re.I
)
ACAO_STAR_HEADER_RE = re.compile(
    r"""['"]Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]""", re.I
)
ACAC_TRUE_RE = re.compile(
    r"""access-control-allow-credentials['"]?\s*[,:=]\s*['"]?true""", re.I
)
CORS_ORIGIN_STAR_RE = re.compile(r"""origin\s*:\s*['"]\*['"]""")
CORS_ORIGIN_REFLECT_RE = re.compile(r"""origin\s*:\s*true\b""")
CORS_CREDS_RE = re.compile(r"""credentials\s*:\s*true""")


def rule_wildcard_cors(project) -> list[Finding]:
    out = []
    for path, text in project.files.items():
        if not path.endswith(tuple(CODE_EXTS)):
            continue
        code = _strip_comment_lines(text)
        star_header = ACAO_STAR_RE.search(code) or ACAO_STAR_HEADER_RE.search(code)
        star_origin = CORS_ORIGIN_STAR_RE.search(code)
        reflect = CORS_ORIGIN_REFLECT_RE.search(code)
        if not (star_header or star_origin or reflect):
            continue
        credentials = bool(ACAC_TRUE_RE.search(code) or CORS_CREDS_RE.search(code))
        if star_header:
            pos = star_header.start()
            what = "Access-Control-Allow-Origin: *"
        elif star_origin:
            pos = star_origin.start()
            what = "cors({ origin: '*' })"
        else:
            pos = reflect.start()
            what = "cors({ origin: true }) reflecting any origin"
        score = 88 if credentials else 50
        detail = (
            "Any website can read this endpoint's responses with the visitor's "
            "cookies attached, which turns a logged-in user's browser into the "
            "attacker's API client."
            if credentials else
            "Any website can read this endpoint's responses. Usually harmless on a "
            "public read, wrong on anything that returns user data."
        )
        out.append(_make(
            "SHIP-007", path, _line_of(code, pos), score,
            f"{what}{' with credentials' if credentials else ''}",
            detail,
        ))
    return out


# --------------------------------------------------------------------------
# SHIP-008  auth enforced only in the browser
# --------------------------------------------------------------------------

USE_CLIENT_RE = re.compile(r"""['"]use client['"]""")
CLIENT_REDIRECT_RE = re.compile(
    r"""(?:router\.(?:push|replace)|redirect|navigate)\s*\(\s*['"`][^'"`]*"""
    r"""(?:login|signin|sign-in|auth)""",
    re.I,
)
CLIENT_GUARD_RE = re.compile(
    r"""if\s*\(\s*!\s*(?:user|session|currentUser|data\??\.user)\s*\)"""
)
CLIENT_DATA_RE = re.compile(r"(?:supabase\s*\.\s*from|fetch\s*\(|axios\.|\.select\s*\()")


def rule_client_side_auth(project) -> list[Finding]:
    out = []
    for path, text in project.files.items():
        if not path.endswith((".tsx", ".jsx", ".ts", ".js", ".vue", ".svelte")):
            continue
        head = text[:800]
        if not USE_CLIENT_RE.search(head):
            continue
        if not (CLIENT_REDIRECT_RE.search(text) and CLIENT_GUARD_RE.search(text)):
            continue
        if not CLIENT_DATA_RE.search(text):
            continue
        pos = CLIENT_GUARD_RE.search(text).start()
        out.append(_make(
            "SHIP-008", path, _line_of(text, pos), 60,
            "client component redirects when there is no user, then fetches data",
            "This guard runs in the visitor's browser, after the JavaScript "
            "downloads. The request that fetches the data is already in the bundle "
            "and can be replayed with curl. If the database has RLS on, this is "
            "cosmetic; if it does not, this is the whole protection.",
        ))
    return out


# --------------------------------------------------------------------------
# SHIP-009  SQL injection
# --------------------------------------------------------------------------

SQLI_TEMPLATE_RE = re.compile(
    r"(?:query|execute|raw|sql|prepare)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`", re.I
)
SQLI_CONCAT_RE = re.compile(
    r"""['"][^'"]*\b(?:select|insert|update|delete)\b[^'"]*['"]{1,2}\s*\+\s*"""
    r"""(?:req\.|request\.|ctx\.|params\.|searchParams|body\.|query\.|input\.|userInput)""",
    re.I,
)
SQL_KEYWORD_RE = re.compile(r"\b(?:select|insert|update|delete|where|from|values)\b", re.I)


def rule_sql_injection(project) -> list[Finding]:
    out = []
    for path, text in project.files.items():
        if not path.endswith(tuple(CODE_EXTS)):
            continue
        for m in SQLI_TEMPLATE_RE.finditer(text):
            snippet = m.group(0)
            if not SQL_KEYWORD_RE.search(snippet):
                continue
            out.append(_make(
                "SHIP-009", path, _line_of(text, m.start()), 90,
                snippet[:120].replace("\n", " "),
                "A template literal is pasted into SQL. Anything the caller puts in "
                "that placeholder is SQL: a search box becomes a database dump, and "
                "with the right driver a shell.",
            ))
        for m in SQLI_CONCAT_RE.finditer(text):
            out.append(_make(
                "SHIP-009", path, _line_of(text, m.start()), 88,
                m.group(0)[:120].replace("\n", " "),
                "Request data is concatenated into a SQL string. Parameterise the "
                "query instead: the database should never parse user input.",
            ))
    return out


# --------------------------------------------------------------------------
# SHIP-010  open Firebase rules
# --------------------------------------------------------------------------

RULES_FILE_RE = re.compile(r"(?:^|/)(?:database|firestore|storage)\.rules(?:\.json)?$")
FIRESTORE_ALLOW_RE = re.compile(r"allow\s+([a-z,\s]+)\s*:\s*if\s+true\s*;", re.I)
MATCH_LINE_RE = re.compile(r"match\s+([^{]+)\{", re.I)


def _walk_json_rules(node, path=()):
    if isinstance(node, dict):
        for key, value in node.items():
            if key in (".read", ".write"):
                yield path + (key,), value
            else:
                yield from _walk_json_rules(value, path + (key,))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _walk_json_rules(value, path + (str(i),))


def rule_open_firebase(project) -> list[Finding]:
    out = []
    for path, text in project.files.items():
        is_json_rules = RULES_FILE_RE.search(path) and path.endswith(".json")
        if is_json_rules:
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                data = None
            if data is not None:
                grouped: dict[str, list[str]] = {}
                for keys, value in _walk_json_rules(data):
                    if value is not True:
                        continue
                    location = "/".join(k for k in keys[:-1] if k != "rules") or "/"
                    grouped.setdefault(location, []).append(keys[-1])
                for location, key_list in grouped.items():
                    root = location in ("", "/")
                    wildcard = "$" in location or "{" in location
                    score = 95 if root else (85 if wildcard else 70)
                    out.append(_make(
                        "SHIP-010", path, 1, score,
                        f"{', '.join(sorted(key_list))} = true at {location}",
                        "Anyone with the project URL can read and write this path "
                        "without signing in. Firebase's own default is deny; this is "
                        "the value a tutorial copies in to make the demo work.",
                    ))
            continue
        if path.endswith(".rules") or path.endswith("firestore.rules"):
            current = "/"
            for i, line in enumerate(text.splitlines(), start=1):
                if MATCH_LINE_RE.search(line):
                    current = line.strip()
                if FIRESTORE_ALLOW_RE.search(line):
                    wildcard = "**" in current
                    out.append(_make(
                        "SHIP-010", path, i, 90 if wildcard else 78,
                        f"allow ... if true; inside match {current}",
                        "`if true` means no auth predicate: the rule reads like a "
                        "rule and behaves like no rules at all.",
                    ))
    return out


# --------------------------------------------------------------------------
# SHIP-011  committed env file
# --------------------------------------------------------------------------

GITIGNORE_ENV_LINES = {".env", ".env*", ".env.*", "*.env", "/.env", ".env.local", "**/.env"}


def gitignore_covers_env(text: str | None) -> bool:
    if not text:
        return False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        if line.rstrip("/") in GITIGNORE_ENV_LINES:
            return True
    return False


def rule_committed_env(project) -> list[Finding]:
    if not project.env_files:
        return []
    if gitignore_covers_env(project.files.get(".gitignore")):
        return []
    out = []
    for path, text in project.env_files.items():
        real_secrets = 0
        for name, value, _line in _env_pairs(text):
            if PLACEHOLDER_RE.match(value):
                continue
            if any(word in name.upper() for word in ("KEY", "SECRET", "TOKEN", "PASSWORD", "URL", "PASS")):
                real_secrets += 1
        score = 75 if real_secrets else 60
        out.append(_make(
            "SHIP-011", path, 1, score,
            f"{path} present, .gitignore does not cover it",
            "The file is in the working tree with nothing keeping it out of git. One "
            "`git add .` publishes every value in it, and history keeps them after "
            "you delete the file.",
        ))
    return out


# --------------------------------------------------------------------------
# SHIP-012  hardcoded auth bypass / default credential
# --------------------------------------------------------------------------

BYPASS_PATTERNS = (
    (re.compile(
        r"""(?:password|passcode|pwd)\s*[=!]==\s*['"](?:admin|password|letmein|123456|"""
        r"""admin123|changeme|test|secret)['"]""", re.I),
     "a password compared to a default literal", 88),
    (re.compile(
        r"""req(?:uest)?\.headers\[['"]x-(?:user-id|forwarded-user|user)['"]\]""", re.I),
     "identity taken from a client-supplied header", 85),
    (re.compile(
        r"""req(?:uest)?\.(?:body|query)\.(?:isAdmin|is_admin|admin|role)\b"""),
     "the role taken from the request", 82),
    (re.compile(
        r"""if\s*\(\s*req(?:uest)?\.query\.(?:admin|debug|test)\s*\)""", re.I),
     "a debug/admin query flag guarding a code path", 70),
)

ROLE_ADMIN_RE = re.compile(r"""role\s*:\s*['"]admin['"]""")
CREATE_CALL_RE = re.compile(r"(?:insert|signup|register|createuser|create_user)", re.I)


def rule_hardcoded_bypass(project) -> list[Finding]:
    out = []
    for path, text in project.files.items():
        if not path.endswith(tuple(CODE_EXTS)):
            continue
        code = _strip_comment_lines(text)
        for pattern, label, score in BYPASS_PATTERNS:
            for m in pattern.finditer(code):
                out.append(_make(
                    "SHIP-012", path, _line_of(code, m.start()), score,
                    label,
                    "A branch decides who you are from something the caller "
                    "controls, or from a literal in the source. This is the check an "
                    "assistant writes when you ask it to make login work for the "
                    "demo, and it survives into production.",
                ))
        if ROLE_ADMIN_RE.search(code) and CREATE_CALL_RE.search(code):
            m = ROLE_ADMIN_RE.search(code)
            out.append(_make(
                "SHIP-012", path, _line_of(code, m.start()), 85,
                "role: 'admin' set on a create call",
                "Every account this code creates is an administrator, including the "
                "ones created by whoever finds the signup route.",
            ))
    return out


RULES_FUNCS = [
    rule_service_key,
    rule_public_secrets,
    rule_rls_disabled,
    rule_permissive_policies,
    rule_public_bucket,
    rule_unauthenticated_route,
    rule_wildcard_cors,
    rule_client_side_auth,
    rule_sql_injection,
    rule_open_firebase,
    rule_committed_env,
    rule_hardcoded_bypass,
]
