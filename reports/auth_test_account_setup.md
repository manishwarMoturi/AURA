# Creating the Supabase Auth test accounts (unblocks the 11 deferred authorization tests)

The 11 identity-based authorization tests need four real Supabase users. Until they exist, those tests are
reported as **DEFERRED** (not passed), and Phase 9 security validation stays incomplete. The steps take
about 10 minutes in the Supabase Dashboard. No SQL is needed, and nothing in AURA's data changes.

## What the tests check

Signed in as real users with the publishable key, exactly as the React app will be:

1. An analyst reads only employees in datasets granted to them.
2. An authenticated user with no access row sees no employee data.
3. An analyst cannot read `behavioral_memory` directly (RPC only).
4. Same-employee memory search is allowed; cross-employee scopes are refused.
5. Memory search in an unauthorised dataset is refused.
6. A senior analyst with the grant may search historical patterns in their dataset.
7. An analyst cannot submit feedback as another analyst; their own feedback is accepted.
8. An analyst may change `alerts.status` but not `risk_score`.
9. An analyst cannot read or write audit logs.
10. An auditor reads audit logs but no employee data.
11. Access-permission changes are audited.

## Step 1: allow email sign-in

Supabase Dashboard → your AURA project → **Authentication → Sign In / Providers → Email**: make sure it is
**enabled**. Public sign-ups can stay **disabled**, because you create the users yourself.

## Step 2: create four users

**Authentication → Users → Add user → Create new user**. For each row: enter the email, a long unique
password (e.g. from a password manager), and tick **Auto Confirm User**.

| Account | Email (use test addresses only) | Role the test gives it during the run |
|---|---|---|
| Analyst | `aura-test-analyst@example.com` | `analyst`, dataset `aura_selftest_rls_a` |
| Senior analyst | `aura-test-senior@example.com` | `senior_analyst`, same dataset, cross-employee grant |
| Auditor | `aura-test-auditor@example.com` | `auditor`, no datasets |
| Outsider | `aura-test-outsider@example.com` | none (no access row) |

Never use a real person's account.

## Step 3: add the credentials to `.env`

`.env` is git-ignored; never commit it or paste it anywhere. Add these eight lines:

```
AURA_TEST_ANALYST_EMAIL=aura-test-analyst@example.com
AURA_TEST_ANALYST_PASSWORD=<password>
AURA_TEST_SENIOR_EMAIL=aura-test-senior@example.com
AURA_TEST_SENIOR_PASSWORD=<password>
AURA_TEST_AUDITOR_EMAIL=aura-test-auditor@example.com
AURA_TEST_AUDITOR_PASSWORD=<password>
AURA_TEST_OUTSIDER_EMAIL=aura-test-outsider@example.com
AURA_TEST_OUTSIDER_PASSWORD=<password>
```

`SUPABASE_PUBLISHABLE_KEY` and `SUPABASE_JWKS_URL` are already set.

## Step 4: do not create `aura_user_access` rows yourself

Each test run, using the server key:
1. grants the roles in the table above;
2. creates a temporary two-dataset fixture (`aura_selftest_rls_a`, `aura_selftest_rls_b`);
3. signs in as each user and runs the checks;
4. removes the fixture and the access rows.

Between runs the four accounts have **no access to any AURA data**. The grants, revocations and fixture
writes remain in `audit_logs`, which is append-only.

## Step 5: run

```
venv\Scripts\python.exe scripts\test_supabase.py
```

Then tell Claude the accounts exist. The next step is to add the **API-level** live identity tests: real
tokens through the FastAPI verifier and resolver against live RLS (dataset isolation, 404 for foreign
objects, the alert compare-and-set as a real analyst, feedback attribution, auditor-only audit access).
They will be written against the real accounts rather than shipped untested now.

## Afterwards

Keep the accounts for later regression runs, or delete them under **Authentication → Users**. Deleting
them changes no AURA data. If a password leaks, delete the account; it has no standing access anyway.

## For manual API testing (optional)

To call the API by hand as one of these users once they have an access row (for example, one granted by an
admin through `PUT /api/v1/admin/users/{id}/access`), get a token from Supabase Auth with the publishable key:

```
curl -s "$SUPABASE_URL/auth/v1/token?grant_type=password" \
  -H "apikey: $SUPABASE_PUBLISHABLE_KEY" -H "Content-Type: application/json" \
  --data '{"email":"aura-test-analyst@example.com","password":"…"}'
```

Use the returned `access_token` as `Authorization: Bearer …`. Tokens expire after the project's JWT
expiry (1 hour by default). Never use the secret key as a bearer token: the API refuses it (401).

## Phase 9b addition: a fifth account and the Phase 9b live tests

The Phase 9b two-person rule needs **two different senior reviewers**. Create one more account, the same way
as in Step 2:

| Account | Email | Role during the run |
|---|---|---|
| Senior analyst #2 | `aura-test-senior2@example.com` | `senior_analyst`, dataset `aura_selftest_9b` (independent reviewer) |

Add to `.env`:

```
AURA_TEST_SENIOR2_EMAIL=aura-test-senior2@example.com
AURA_TEST_SENIOR2_PASSWORD=<password>
```

After migration 009 is deployed (and only then), run:

```
venv\Scripts\python.exe scripts\test_phase9b_live.py --execute
venv\Scripts\python.exe scripts\test_supabase.py          # the 11 Phase 9 identity tests (009-aware)
```

`test_phase9b_live.py` has 12 checks. It uses real tokens through the real API verifier (JWKS) and
user-JWT clients, and it works on an isolated `aura_selftest_9b` fixture. It removes the fixture by erasing
its two employees, which cascades to the 009 records, and it restores the access rows. The demonstration
alerts and other counts are checked unchanged at the end.

Without `--execute`, or before deployment, it writes nothing and reports every check DEFERRED.

**Known limit of a five-account setup:** a third independent senior is needed to *resolve* a disagreement.
With only two seniors, the test checks that neither party can resolve it and that it stays open. Add a
`SENIOR3` (or an admin) account if you want the resolution itself run live.
