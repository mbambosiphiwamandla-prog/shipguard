"""One test class per rule: it fires where it should and stays quiet where it should not."""

import unittest

from tests.helpers import ANON_JWT, SERVICE_JWT, ProjectCase


class ServiceKeyTests(ProjectCase):
    def test_literal_service_role_jwt_in_a_client_module(self):
        found = self.findings_for({
            "lib/admin.ts": f'export const admin = createClient(url, "{SERVICE_JWT}");\n',
        }, "SHIP-001")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].score, 100)
        self.assertNotIn(SERVICE_JWT, found[0].evidence)
        self.assertIn("masked", found[0].evidence)

    def test_anon_key_is_public_by_design(self):
        found = self.findings_for({
            "lib/supabase.ts": f'export const anon = createClient(url, "{ANON_JWT}");\n',
        }, "SHIP-001")
        self.assertEqual(found, [])

    def test_public_variable_named_for_the_service_key(self):
        found = self.findings_for({
            ".env.local": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=sb_secret_abc123\n",
        }, "SHIP-001")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].score, 95)

    def test_service_key_in_a_gitignored_env_file_is_not_a_finding(self):
        found = self.findings_for({
            ".gitignore": "node_modules\n.env*\n",
            ".env.local": f"SUPABASE_SERVICE_ROLE_KEY={SERVICE_JWT}\n",
        }, "SHIP-001")
        self.assertEqual(found, [])

    def test_one_finding_per_exposed_variable(self):
        found = self.findings_for({
            ".env.local": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=sb_secret_abc123\n",
            "lib/supabase.ts": "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n",
        }, "SHIP-001")
        self.assertEqual(len(found), 1)
        self.assertEqual(len(found[0].locations), 2)


class PublicSecretTests(ProjectCase):
    def test_vendor_secret_in_a_public_variable(self):
        found = self.findings_for({
            ".env": "NEXT_PUBLIC_STRIPE_SECRET_KEY=stripe_secret_value_here\n",
        }, "SHIP-002")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "critical")

    def test_placeholder_values_are_ignored(self):
        found = self.findings_for({
            ".env": "NEXT_PUBLIC_OPENAI_API_KEY=your-key-here\n",
        }, "SHIP-002")
        self.assertEqual(found, [])

    def test_live_key_literal_in_client_source(self):
        found = self.findings_for({
            "lib/stripe.ts": 'export const stripe = new Stripe("sk_live_51TestAbcdefghijklmnop");\n',
        }, "SHIP-002")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].score, 92)
        self.assertNotIn("sk_live_51TestAbcdefghijklmnop", found[0].evidence)

    def test_key_in_a_gitignored_env_file_is_not_a_finding(self):
        found = self.findings_for({
            ".gitignore": ".env*\n",
            ".env.local": "STRIPE_SECRET_KEY=sk_live_51TestAbcdefghijklmnop\n",
        }, "SHIP-002")
        self.assertEqual(found, [])

    def test_service_key_is_left_to_the_other_rule(self):
        found = self.findings_for({
            ".env": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=sb_secret_abc123\n",
        }, "SHIP-002")
        self.assertEqual(found, [])


class RlsDisabledTests(ProjectCase):
    def test_table_without_rls(self):
        found = self.findings_for({
            "supabase/migrations/0001.sql": "create table public.notes (\n  id bigint primary key\n);\n",
        }, "SHIP-003")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].context["table"], "notes")

    def test_enable_in_a_later_migration_counts(self):
        found = self.findings_for({
            "supabase/migrations/0001.sql": "create table public.notes (id bigint primary key);\n",
            "supabase/migrations/0002.sql": "alter table public.notes enable row level security;\n",
        }, "SHIP-003")
        self.assertEqual(found, [])

    def test_one_finding_per_table(self):
        found = self.findings_for({
            "db/schema.sql": "create table public.a (id int);\ncreate table if not exists b (id int);\n",
        }, "SHIP-003")
        self.assertEqual(len(found), 2)

    def test_no_sql_no_findings(self):
        self.assertEqual(self.findings_for({"app/page.tsx": "export default 1;\n"}, "SHIP-003"), [])


class PermissivePolicyTests(ProjectCase):
    def test_policy_for_all_rows(self):
        found = self.findings_for({
            "db/0001.sql": 'create policy "wide open" on public.notes for all using (true);\n',
        }, "SHIP-004")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")

    def test_select_only_is_medium(self):
        found = self.findings_for({
            "db/0001.sql": 'create policy "public read" on public.products for select using (true);\n',
        }, "SHIP-004")
        self.assertEqual(found[0].severity, "medium")

    def test_ownership_predicate_is_fine(self):
        found = self.findings_for({
            "db/0001.sql": (
                'create policy "own" on public.notes for select\n'
                "  using (auth.uid() = user_id);\n"
            ),
        }, "SHIP-004")
        self.assertEqual(found, [])


class PublicBucketTests(ProjectCase):
    def test_public_bucket(self):
        found = self.findings_for({
            "db/0001.sql": (
                "insert into storage.buckets (id, name, public)\n"
                "values ('avatars', 'avatars', true);\n"
            ),
        }, "SHIP-005")
        self.assertEqual(len(found), 1)

    def test_private_bucket(self):
        found = self.findings_for({
            "db/0001.sql": (
                "insert into storage.buckets (id, name, public)\n"
                "values ('docs', 'docs', false);\n"
            ),
        }, "SHIP-005")
        self.assertEqual(found, [])


class UnauthenticatedRouteTests(ProjectCase):
    def test_write_route_with_no_auth(self):
        found = self.findings_for({
            "app/api/notes/route.ts": (
                'import { NextResponse } from "next/server";\n'
                "export async function POST(request: Request) {\n"
                "  const body = await request.json();\n"
                '  await db.from("notes").insert(body);\n'
                "  return NextResponse.json({ ok: true });\n"
                "}\n"
            ),
        }, "SHIP-006")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].score, 80)
        self.assertEqual(found[0].line, 2)

    def test_route_that_reads_a_session(self):
        found = self.findings_for({
            "app/api/notes/route.ts": (
                "export async function GET() {\n"
                "  const { data: { user } } = await supabase.auth.getUser();\n"
                '  if (!user) return NextResponse.json({}, { status: 401 });\n'
                '  return NextResponse.json(await supabase.from("notes").select("*"));\n'
                "}\n"
            ),
        }, "SHIP-006")
        self.assertEqual(found, [])

    def test_a_comment_that_says_auth_is_not_an_auth_check(self):
        found = self.findings_for({
            "app/api/notes/route.ts": (
                "// TODO: add an auth check here\n"
                "export async function POST(request: Request) {\n"
                '  await db.from("notes").insert({});\n'
                "}\n"
            ),
        }, "SHIP-006")
        self.assertEqual(len(found), 1)

    def test_helper_module_is_not_a_route(self):
        found = self.findings_for({
            "lib/notes.ts": 'export const save = (body) => db.from("notes").insert(body);\n',
        }, "SHIP-006")
        self.assertEqual(found, [])

    def test_route_without_data_access_is_quiet(self):
        found = self.findings_for({
            "app/api/ping/route.ts": "export async function GET() {\n  return Response.json({ ok: true });\n}\n",
        }, "SHIP-006")
        self.assertEqual(found, [])


class WildcardCorsTests(ProjectCase):
    def test_wildcard_with_credentials(self):
        found = self.findings_for({
            "middleware.ts": (
                "const r = NextResponse.next();\n"
                'r.headers.set("Access-Control-Allow-Origin", "*");\n'
                'r.headers.set("Access-Control-Allow-Credentials", "true");\n'
            ),
        }, "SHIP-007")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].score, 88)

    def test_wildcard_alone_is_medium(self):
        found = self.findings_for({
            "middleware.ts": 'r.headers.set("Access-Control-Allow-Origin", "*");\n',
        }, "SHIP-007")
        self.assertEqual(found[0].severity, "medium")

    def test_named_origin_is_fine(self):
        found = self.findings_for({
            "middleware.ts": 'r.headers.set("Access-Control-Allow-Origin", "https://app.example.com");\n',
        }, "SHIP-007")
        self.assertEqual(found, [])

    def test_reflected_origin_with_credentials(self):
        found = self.findings_for({
            "app/api/x/route.ts": "const opts = cors({ origin: true, credentials: true });\n",
        }, "SHIP-007")
        self.assertEqual(found[0].score, 88)

    def test_star_origin_without_credentials(self):
        found = self.findings_for({
            "app/api/x/route.ts": 'const opts = cors({ origin: "*" });\n',
        }, "SHIP-007")
        self.assertEqual(found[0].severity, "medium")


CLIENT_PAGE = '''"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

export default function Page() {
  const router = useRouter();
  useEffect(() => {
    getUser().then(({ data }) => {
      if (!data.user) {
        router.push("/login");
        return;
      }
      fetch("/api/orders");
    });
  }, [router]);
  return null;
}
'''


class ClientSideAuthTests(ProjectCase):
    def test_browser_only_guard(self):
        found = self.findings_for({"app/dashboard/page.tsx": CLIENT_PAGE}, "SHIP-008")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")

    def test_server_component_is_not_flagged(self):
        found = self.findings_for(
            {"app/dashboard/page.tsx": CLIENT_PAGE.replace('"use client";', "")}, "SHIP-008"
        )
        self.assertEqual(found, [])


class SqlInjectionTests(ProjectCase):
    def test_template_literal_sql(self):
        found = self.findings_for({
            "lib/db.ts": "const rows = await db.query(`select * from t where id = '${id}'`);\n",
        }, "SHIP-009")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "critical")

    def test_parameterised_query_is_fine(self):
        found = self.findings_for({
            "lib/db.ts": 'const rows = await db.query("select * from t where id = $1", [id]);\n',
        }, "SHIP-009")
        self.assertEqual(found, [])

    def test_request_data_concatenated_into_sql(self):
        found = self.findings_for({
            "lib/db.ts": (
                'const rows = await db.query("select * from t where id = \'" + req.body.id + "\'");\n'
            ),
        }, "SHIP-009")
        self.assertEqual(len(found), 1)


class OpenFirebaseTests(ProjectCase):
    def test_root_open_reported_once(self):
        found = self.findings_for({
            "database.rules.json": '{"rules": {".read": true, ".write": true}}\n',
        }, "SHIP-010")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].score, 95)
        self.assertIn(".read", found[0].evidence)
        self.assertIn(".write", found[0].evidence)

    def test_wildcard_path_is_high(self):
        found = self.findings_for({
            "database.rules.json": '{"rules": {"users": {"$uid": {".read": true}}}}\n',
        }, "SHIP-010")
        self.assertEqual(found[0].score, 85)

    def test_firestore_allow_if_true(self):
        found = self.findings_for({
            "firestore.rules": (
                "service cloud.firestore {\n"
                "  match /databases/{database}/documents {\n"
                "    match /{document=**} {\n"
                "      allow read, write: if true;\n"
                "    }\n"
                "  }\n"
                "}\n"
            ),
        }, "SHIP-010")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "critical")

    def test_deny_is_quiet(self):
        found = self.findings_for({
            "database.rules.json": '{"rules": {".read": false, ".write": false}}\n',
        }, "SHIP-010")
        self.assertEqual(found, [])


class CommittedEnvTests(ProjectCase):
    def test_env_without_a_gitignore_rule(self):
        found = self.findings_for({
            ".env": "API_KEY=abc\n",
            ".gitignore": "node_modules\n",
        }, "SHIP-011")
        self.assertEqual(len(found), 1)

    def test_env_covered_by_gitignore(self):
        found = self.findings_for({
            ".env": "API_KEY=abc\n",
            ".gitignore": "node_modules\n.env*\n!.env.example\n",
        }, "SHIP-011")
        self.assertEqual(found, [])

    def test_env_example_is_fine(self):
        found = self.findings_for({".env.example": "API_KEY=\n"}, "SHIP-011")
        self.assertEqual(found, [])


class HardcodedBypassTests(ProjectCase):
    def test_default_password_literal(self):
        found = self.findings_for({
            "app/api/login/route.ts": 'if (password === "admin") { return ok(); }\n',
        }, "SHIP-012")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].score, 88)

    def test_identity_from_a_header(self):
        found = self.findings_for({
            "app/api/admin/route.ts": 'const userId = request.headers["x-user-id"];\n',
        }, "SHIP-012")
        self.assertEqual(found[0].score, 85)

    def test_admin_role_hardcoded_on_create(self):
        found = self.findings_for({
            "app/api/signup/route.ts": 'await db.from("profiles").insert({ email, role: "admin" });\n',
        }, "SHIP-012")
        self.assertEqual(len(found), 1)

    def test_real_login_check_is_quiet(self):
        found = self.findings_for({
            "app/api/login/route.ts": (
                'const ok = await verifyPassword(user.password_hash, password);\n'
                "if (!ok) return unauthorized();\n"
            ),
        }, "SHIP-012")
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
