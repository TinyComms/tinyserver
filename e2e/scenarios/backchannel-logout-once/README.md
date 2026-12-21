# A back-channel logout token works once

Run `sh e2e/scenarios/backchannel-logout-once/run.sh` with both
`TEST_DATABASE_URL_MIGRATE` and `TEST_DATABASE_URL` pointing to an owned disposable
Postgres 17 service, initialized with `docker/postgres/init/01-roles.sh`. The owner role
needs CREATEDB. Each test creates and destroys its own uniquely named database. No existing
server or community database is used.

The driver calls the real router. A fixture provider signs a logout token, the test posts
it to `POST /v1/auth/backchannel-logout`, and the sessions of that person at that issuer
end. The same token posted again inside the window of its `iat` must answer
`400 invalid_request` and end nothing, also for a session the person opened in between. A
token with another `jti` is another logout and is accepted. A token whose `iat` is older
than the window is refused; one issued ten seconds before the end of the window is
accepted, and its repeat refused. On the base server the first test fails: the second post
answers `200` and ends the session opened in between.

This is API integration evidence. It does not certify a released tinyclient on any
platform: no client makes this call, an identity provider posts the token. Do not post an
aggregate `e2e-proof` from this driver.
