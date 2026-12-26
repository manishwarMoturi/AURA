    # Creating the Supabase test accounts for the live authorisation tests

`scripts/test_supabase.py` holds 11 live checks that need real signed-in users. Until four test accounts exist, they are reported as **blocked**. The checks cover:

- dataset scoping;
- a user with no access row;
- direct `behavioral_memory` reads;
- RPC scopes and datasets;
- the senior-analyst grant;
- feedback impersonation and backdating;
- column-level alert updates;
- audit-log visibility;
- access-change auditing.

## 1. Allow email/password sign-in
In the Supabase Dashboard, go to **Authentication → Sign In / Providers → Email** and make sure the Email provider is **enabled**. Public sign-ups can stay disabled: the accounts are created by hand below.

## 2. Create four users
Go to **Authentication → Users → Add user → Create new user**. Create one user for each row below, tick **Auto Confirm User**, and give each one a long, unique password.

| Purpose | Suggested email | Role given *only while the test runs* |
|---|---|---|
| Analyst | `aura-test-analyst@example.com` | `analyst`, dataset `aura_selftest_rls_a` |
| Senior analyst | `aura-test-senior@example.com` | `senior_analyst`, same dataset, cross-employee retrieval allowed |
| Auditor | `aura-test-auditor@example.com` | `auditor`, no datasets |
| Outsider | `aura-test-outsider@example.com` | none (no access row) |

Use test addresses only. Never use a real staff account.

## 3. Put the credentials in `.env` (git-ignored, never committed)
```
AURA_TEST_ANALYST_EMAIL=aura-test-analyst@example.com
AURA_TEST_ANALYST_PASSWORD=...
AURA_TEST_SENIOR_EMAIL=aura-test-senior@example.com
AURA_TEST_SENIOR_PASSWORD=...
AURA_TEST_AUDITOR_EMAIL=aura-test-auditor@example.com
AURA_TEST_AUDITOR_PASSWORD=...
AURA_TEST_OUTSIDER_EMAIL=aura-test-outsider@example.com
AURA_TEST_OUTSIDER_PASSWORD=...
```
`SUPABASE_PUBLISHABLE_KEY` must also be set; it already is. The tests sign in with the publishable key exactly as a front end would. The secret key is used only for setup and cleanup.

## 4. Do not add `aura_user_access` rows yourself
During each run the test does the following:
1. Grants the three roles above, using the service role.
2. Creates a temporary two-dataset fixture: `aura_selftest_rls_a` and `aura_selftest_rls_b`.
3. Runs the checks as each user.
4. Deletes the fixture and the access rows, and signs the users out.

Outside a test run, the four accounts have **no access to any AURA data**. The access grants and revocations, and the fixture writes, remain in `audit_logs` because the log is append-only.

## 5. Run
```
venv\Scripts\python.exe scripts\test_supabase.py
venv\Scripts\python.exe scripts\build_integration_report.py
```

## 6. Afterwards
You can keep the accounts for later regression runs or delete them under **Authentication → Users**. Deleting them changes no AURA data.
