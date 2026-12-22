# A read-only suspension signs no proposal and makes no member

Run `sh e2e/scenarios/read-only-suspension-writes-nothing/run.sh` with both
`TEST_DATABASE_URL_MIGRATE` and `TEST_DATABASE_URL` pointing to an owned disposable
Postgres 17 service, initialized with `docker/postgres/init/01-roles.sh`. The owner role
needs CREATEDB. Each test creates and destroys its own uniquely named database. No existing
server or community database is used.

The driver calls the real router with real MLS clients (`openmls`, as tinyclient runs it),
a software passkey and the fake OIDC provider of the test suites. After
`tinyserver operator suspend --read-only`:

- `GET /v1/e2ee/conversations/{id}` and `GET /v1/e2ee/conversations/{id}/handshake` answer
  `200` with what is stored and leave the signed proposals and the handshake log as they
  were; the member still reads the conversation's messages. On the base server the read
  signs the proposal that waited and adds a row to the log.
- Passkey sign-up with an invite: `signup/begin` and `signup/finish` are `503 read_only`
  with the notice, no user, membership or ceremony is written and the invite is unspent,
  while a member still signs in. A kicked person's passkey sign-in carrying an invite is
  turned away with `not_member`. On the base server the sign-up makes the account and the
  sign-in lets the kicked person back in.
- The provider's callback signs a member in, with an invite or not, and turns somebody new
  away with `not_member`. Nobody joins by a provider's group and nobody is lifted to admin.
  `POST /v1/auth/join` is `503 read_only` and no sign-up link is asked of the provider. On
  the base server the newcomer joins, the member is lifted and the link is made.

Each test also runs its path with no suspension, before the suspension or after a resume,
so the read still signs what is due and the invite, the group and the sign-up link still
let people in.

This is API integration evidence. It does not certify a released tinyclient on any
platform: no released client has a screen for these calls, and what a client sees is what
it already handles (pending proposals with `issued: false`, `error=not_member` on the
redirect, a `503` from a sign-up step). It says nothing about the reconciliation that
`app_e2ee_info` runs inside Postgres on every read of a conversation, which goes on while
the community is suspended and can add an unsigned pending row for a device that was
already waiting. Do not post an aggregate `e2e-proof` from this driver.
