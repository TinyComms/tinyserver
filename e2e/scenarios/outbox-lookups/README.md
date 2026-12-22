# The outbox rows of a message or a person

Run `sh e2e/scenarios/outbox-lookups/run.sh` with both `TEST_DATABASE_URL_MIGRATE` and
`TEST_DATABASE_URL` pointing to an owned disposable Postgres 17 service, initialized with
`docker/postgres/init/01-roles.sh`. The owner role needs CREATEDB. Each test creates and destroys
its own uniquely named database. No existing server or community database is used.

An edited or deleted message rewrites its earlier rows in the live event history, and deleting an
account removes and rewrites the rows that name the person. Each of the five statements that do
that (`app_scrub_outbox` in 0022; `app_delete_account` and `users_scrub_group_outbox` in 0056)
looked for its rows by reading every row the outbox keeps, the last 24 hours of events, and an
account deletion did it twice for every message the person wrote. Migration 0064 gives each
statement an index.

The driver draws the plan Postgres makes for each statement, with sequential and plain index
scans priced out, and requires the plan to name the statement's index. On the base server both
tests fail: the outbox has its primary key only, so no plan names an index. The plan is what is
checked, not a timing. The outbox of a test database is one page, and on one page a scan is the
right plan even with the indexes.

This is evidence from the database's query plans: no request goes through the server. It does
not certify a released tinyclient on any platform: no wire field, status code or stored row
changes, and no released client has a screen for it. The plans show that each index can serve its
statement, not that the planner chooses it on an outbox of a real size. What the rows become is
covered in part by `deleting_an_account_removes_the_person_and_what_they_said` in
`crates/api/tests/privacy.rs`, which runs with the suite and has no group; no test asserts a
scrubbed name in a `group.created` or `group.member_added` row. Do not post an aggregate
`e2e-proof` from this driver.
