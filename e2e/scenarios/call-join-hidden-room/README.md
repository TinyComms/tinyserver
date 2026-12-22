# A joiner who loses sight of a room

Run `sh e2e/scenarios/call-join-hidden-room/run.sh` with both
`TEST_DATABASE_URL_MIGRATE` and `TEST_DATABASE_URL` pointing to an owned disposable
Postgres 17 service, initialized with `docker/postgres/init/01-roles.sh`. The owner role
needs CREATEDB. Each test creates and destroys its own uniquely named database. No existing
server or community database is used.

The driver talks to the real router over a WebSocket, with no SFU. Two members sit in a
room's call. A third sends `call.join`. The test holds that join's room check on a table
lock (`rooms`, taken as the owner in a transaction) until Postgres reports a backend
waiting on it, then commits an override that denies the room to @everyone and lets the join
go. The check had its snapshot from before it waited, so it passes and the joiner takes a
seat. The room read after the seat is a new statement: it finds the joiner may no longer
see the room. The join must answer `not_found`, the joiner's own seat must end with
`call.left` `removed`, and the other two must still be in the call (`ready.calls`). On the
base server the first test fails: every seat in the room ends as `room_deleted`, so the
call is over for everyone. The second test does the same with the room deleted instead of
hidden and asks that both seats end as `room_deleted`. It passes on the base server too,
and guards the half of the fix that must not change.

This is API integration evidence. It does not certify a released tinyclient on any
platform: no released client can time this race, and the frames are ones it already
handles, `not_found` and `call.left` with `removed`. Do not post an aggregate `e2e-proof`
from this driver.
