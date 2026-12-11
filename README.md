# ShipGuard

> **Inspired by the week in December 2026 when Australia's breaches stopped being one
> company's problem.** In seven days Woolworths lost the names, dates of birth, home
> addresses, emails, phone numbers and Everyday Rewards numbers of **14 million
> customers**; Australia Post lost more than **5 million**; Bunnings (70,000 records),
> Boost Juice, Crown Resorts and the Attorney-General's Department were all hit. The
> national cyber security coordinator described a whole-of-nation response, and the
> Treasurer said the part that matters for anyone building software: the technology
> available to attackers "is becoming easier to access", and attacks will be "even
> more automated, more aggressive and more frequent". The same day, the head of the
> Australian Signals Directorate asked businesses to cut down the servers and
> internet-connected systems they do not need.
> Source: [ABC News, 11 December 2026](https://www.abc.net.au/news/2026-12-11/cyberhacks-data-breach-briefing-bunnings-woolworths/107488198)

Most new web apps are now written with an AI assistant, by people who are not
security engineers, against defaults chosen for convenience. Supabase hands out an
`anon` key that is public by design and a `service_role` key that ignores row level
security; put the second one in a `NEXT_PUBLIC_` variable and the database is open to
the internet with nothing in the build complaining. Firebase rules start at deny, so
every tutorial flips them to `true` to make the demo work. Next.js inlines anything
prefixed `NEXT_PUBLIC_` into the JavaScript every visitor downloads.

**That is the whole reason this project exists.** A signature check would pass these
apps: they are built exactly as the demo asked. The useful signals are what the app
hands to the browser, what the database allows, what the API answers without asking
who is calling, and how the project is wired.

## What it does

ShipGuard reads a project's files and runs twelve rules across five stages. It is
static analysis only: it never runs, imports or installs anything it scans, and it
makes no network calls.

1. **`scan`** - 12 rules, a 0-100 score per finding, an app score, stage coverage,
   and reports in text, JSON, Markdown and SARIF. `--fail-on high` turns it into a CI
   gate.
2. **`harness`** - the part that makes it evidence rather than a folder of regexes.
   Seven synthetic apps: one that gets everything wrong, one that gets everything
   right, and five that each break one layer of it. The harness checks that every
   rule fires where it should and stays quiet where it should not, including on the
   app that does it properly.
3. **`fix`** - for the three kinds of finding that can be fixed without guessing at intent,
   ShipGuard writes the change and shows you the diff: a `.gitignore` rule, a
   migration that turns row level security on for the tables that were created
   without it, and Firebase rules set back to deny. Everything else is a decision
   about who may see what, so it stops and says so.

## Quickstart

Python 3.10+. No dependencies, standard library only.

```bash
# Harness matrix, then a full report on the app that gets everything wrong
python3 -m shipguard demo

# Scan a project
python3 -m shipguard scan path/to/app

# Other report formats
python3 -m shipguard scan path/to/app --format sarif --out app.sarif
python3 -m shipguard scan path/to/app --format markdown --out app.md

# Gate a pipeline on high or worse
python3 -m shipguard scan path/to/app --fail-on high

# See the mechanical fixes, then apply them
python3 -m shipguard fix path/to/app
python3 -m shipguard fix path/to/app --apply

# List the rules, run the tests
python3 -m shipguard rules
python3 -m unittest discover -s tests -t .
```

## Sample output (real run on `fixtures/trusting_input`)

```
ShipGuard 1.0.0
fixtures/trusting_input  5 file(s) scanned
score 95/100  verdict critical  rules fired 2  stages covered 2/5 (entry, auth)

  CRITICAL SHIP-009  SQL built by string interpolation  [T1190]
      app/api/search/route.ts:15
      evidence: query(`select id, name from products where name like '%${term}%'`
      A template literal is pasted into SQL. Anything the caller puts in that placeholder is SQL: a
      search box becomes a database dump, and with the right driver a shell.

  CRITICAL SHIP-012  Hardcoded auth bypass or default credential  [T1078.001, T1110.001]
      app/api/login/route.ts:5
      evidence: a password compared to a default literal
      A branch decides who you are from something the caller controls, or from a literal in the
      source. This is the check an assistant writes when you ask it to make login work for the demo,
      and it survives into production.

  HIGH     SHIP-012  Hardcoded auth bypass or default credential  [T1078.001, T1110.001]
      app/api/login/route.ts:8
      evidence: the role taken from the request
      A branch decides who you are from something the caller controls, or from a literal in the
      source. This is the check an assistant writes when you ask it to make login work for the demo,
      and it survives into production.

SUMMARY  rules fired 2  stages covered 2/5 (entry, auth)
  severities: critical 2, high 1, medium 0, low 0
```

On the app that gets everything wrong, the same tool prints:

```
SUMMARY  rules fired 12  stages covered 5/5 (exposure, data, entry, auth, config)
  severities: critical 8, high 7, medium 3, low 0
  4 finding(s) have a mechanical fix (FIX-FIREBASE, FIX-GITIGNORE, FIX-RLS) - run `python3 -m shipguard fix <path>` for the diff
```

## Fixture matrix (real run)

```
fixture          files  score  verdict   fired missed  unexpected  result
browser_leak         7     95  critical      2      0           0  PASS
open_firebase        6     95  critical      1      0           0  PASS
quiet_app           11      0  clean         0      0           0  PASS
rls_gap              5     78  high          1      0           0  PASS
route_gap            5     65  high          2      0           0  PASS
trusting_input       5     95  critical      2      0           0  PASS
vibe_app            15    100  critical     12      0           0  PASS

7/7 fixtures behaved as documented.
```

`quiet_app` is the one that matters most. It is a small Next.js and Supabase app with
row level security on, ownership predicates instead of `using (true)`, a session check
inside every route handler, a gitignored `.env`, server-only keys and no wildcard
CORS. ShipGuard reports **zero findings** on it, which is the only way to know the
twelve rules are not just noise.

The five middle fixtures each isolate one layer of the same failure, so the matrix
shows which rule carries which mistake rather than only that the tool noticed
something.

## Fixing: the diff is the output

```
FIX-RLS  supabase/migrations/20261211191247_shipguard_enable_rls.sql
  enable row level security on 1 table(s): notes

applied 1 change(s): supabase/migrations/20261211191247_shipguard_enable_rls.sql
score 78/100 (high) -> 0/100 (clean)
findings 1 -> 0
```

The score going to zero is the point of the `rls_gap` fixture: it contains one table
created without row level security and nothing else. ShipGuard adds the migration and
the finding disappears. On `vibe_app` the same three fixes remove five findings and
the score stays at 100, because the exposed keys and the unauthenticated routes are
still there. A patch cannot decide who should be allowed to read a table.

## The rules

| ID | Detection | Stage | MITRE ATT&CK | Default severity |
|---|---|---|---|---|
| SHIP-001 | Supabase `service_role` key reachable from the browser | exposure | T1552.001, T1078 | critical |
| SHIP-002 | Secret API key in a public variable, or committed in source | exposure | T1552.001, T1567 | critical |
| SHIP-003 | Table created without row level security | data | T1078, T1530 | high |
| SHIP-004 | RLS policy that allows everything (`using (true)`) | data | T1530, T1078 | high, medium for select-only |
| SHIP-005 | Storage bucket created as public | data | T1530 | medium |
| SHIP-006 | API route with no authentication check | entry | T1190, T1078 | high on writes, medium on reads |
| SHIP-007 | Wildcard CORS | entry | T1190, T1550.001 | high with credentials, medium without |
| SHIP-008 | Authentication enforced only in the browser | auth | T1078, T1190 | high |
| SHIP-009 | SQL built by string interpolation | entry | T1190 | critical |
| SHIP-010 | Firebase rules open to everyone | config | T1530, T1078 | critical at the root, high on a wildcard path |
| SHIP-011 | Environment file in the repo with no gitignore rule | config | T1552.001, T1213 | high |
| SHIP-012 | Hardcoded auth bypass or default credential | auth | T1078.001, T1110.001 | critical |

Severity is derived from the score a finding ends up with, not fixed per rule. A
`service_role` key written into a client module scores 100; the same key in a file
that only the server imports scores lower but still fires, because a key in git is a
key in git. A `using (true)` policy on `select` is a medium where the same predicate on
`update` or `delete` is critical.

## How the score works

The app score starts at the worst single finding and adds five points for each
additional stage that produced one. One exposed key is a fire. An exposed key plus an
open table plus a route that answers anyone is a breach waiting for a crawler. The
score saturates at 100, so read the finding list, not only the number.

## What it does not catch, on purpose

The harness and the README say this instead of hiding it:

- **Business logic, including mass assignment.** `insert(request.body)` with a `role`
  field in it is a privilege escalation. ShipGuard sees an insert and cannot see that
  the caller chose the role. That is the next rule, and it needs an allowlist to know
  what is legitimate.
- **Auth that exists but is wrong.** A route that calls `getUser()` and then trusts
  `?user_id=` from the query string passes SHIP-006. Presence of a session read is
  not proof the session decides anything.
- **Patterns, not a parser.** Rules are line-oriented. A helper that builds the SQL,
  a wrapper around `fetch`, or a route generated from a config file can hide the
  shape the rule looks for. The fixture apps are small on purpose; a large real app
  will produce false negatives before false positives.
- **Frameworks beyond Next.js, Supabase and Firebase.** Express, Django, Rails and
  Laravel appear only through the generic route and SQL rules.
- **Anything at runtime.** No dependency CVEs, no TLS configuration, no live headers,
  no authentication flow testing. Those are different tools.
- **Test files, lockfiles and `node_modules` are skipped** so a fake key in a test does
  not cry wolf. The trade-off is real: a real key in a skipped file is missed.
- **Client versus server is a heuristic.** Paths and `'use client'` decide whether a
  file is bundled for the browser. A service key in an unusual server path still
  fires, deliberately.

## CI

The workflow lives in `docs/github-actions-ci.yml`: tests and the fixture harness on
Python 3.10, 3.11 and 3.12. It is not in `.github/workflows/` because pushing a
workflow file needs a token with the `workflow` scope, and this one does not have it.
Copy it there and it runs on the next push.

To gate a repository on your own rules:

```yaml
- run: pip install .
- run: shipguard scan . --fail-on high --format sarif --out shipguard.sarif
```

## Tests

103 tests, standard library `unittest`. They cover every rule's positive and
negative case, the scoring, the fixture harness, all four report formats (including
that no report ever echoes a raw key), and the fix planner and applier against a real
copy of a fixture.

## Credits and prior art

The ideas here are not new and the credit belongs elsewhere: Supabase's own
[row level security](https://supabase.com/docs/guides/database/postgres/row-level-security)
and [API key](https://supabase.com/docs/guides/api/api-keys) documentation explains
exactly why the `service_role` key must never reach a browser, Firebase's
[security rules basics](https://firebase.google.com/docs/rules/basics) explains the
deny-by-default model, and Next.js documents which
[environment variables](https://nextjs.org/docs/app/guides/environment-variables) are
inlined into client bundles. Semgrep and CodeQL do far more thorough static analysis.
This project is a small, readable, dependency-free version of the checks that would
have caught the specific mistakes AI assistants make most often.

All the fixture apps are synthetic. Nothing here attacks anything.

Built as a learning project on synthetic data. I designed it and built it with AI help.
