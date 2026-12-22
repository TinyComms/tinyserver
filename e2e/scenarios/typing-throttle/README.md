# A typing frame: its own rate, and no permission lookup per member in a channel everyone can view

Issue [#99](https://github.com/TinyComms/tinyserver/issues/99), finding SF-6. A typing frame in
a channel cost a permission lookup for every member of the community, and nothing slowed a
socket down except the 20 frames a second that every client frame shares, on each of a
person's three sockets.

Run `sh e2e/scenarios/typing-throttle/run.sh` with both `TEST_DATABASE_URL_MIGRATE` and
`TEST_DATABASE_URL` pointing to an owned disposable Postgres 17 service, initialized with
`docker/postgres/init/01-roles.sh`. The owner role needs CREATEDB. Each test creates and
destroys its own uniquely named database. No existing server or community database is used.
The second test counts calls of the channel permission function with a wrapper that carries the
function's name, because Postgres's own function statistics are open to a superuser only. The
owner role renames the function and creates the wrapper, in the test's own database.

The driver runs two server integration tests against fresh databases:

- `live::typing_past_its_own_rate_is_refused_and_reaches_nobody`. A member sends twenty
  `typing` frames in a row over one live socket, in the channel everyone can view. The first is
  `ok` and reaches the other two members as `{"type":"typing","conversation_id":…,"user_id":…}`,
  the frame every client already knows. Some of the twenty are `error` `slow_down`. Each `ok`
  was relayed exactly once, a refused frame reached nobody, and no socket is closed. On the base
  server the test fails: all twenty are `ok`, because `typing` has no rate of its own.
- `messages::a_typing_frame_in_a_channel_everyone_can_view_costs_no_permission_lookup_per_member`.
  Seven members, and then forty. What one typing frame in a channel everyone can view costs in
  calls of the channel permission function must not grow by a call per member. The same test
  pins who sees a typing frame: every other member in that channel, only the members who can
  view a restricted channel, the other person in a direct. On the base server the test fails:
  the function runs once per member, so a frame cost 7 calls with seven members and 42 with
  forty.

What a person sees does not change. A released client sends a typing frame at most every 8
seconds per conversation and shows "typing" for 8 seconds after one, so it never meets the
rate (5 at once, then one every 3 s on a socket) and its indicator stays up as before. It shows
typing in a direct and a group and ignores it in channels; the server still relays it in
channels, to the same people as before.

This is server integration evidence. It does not certify a released tinyclient on any
platform, and no client needed a change. Do not post an aggregate `e2e-proof` from this
driver.

Privacy stays as documented: typing is not stored, the frame carries ids only, and who is
allowed to send and receive one is decided exactly as before. `docs/calls.md` says what the
rate is and who receives a frame.

Migration `0064_typing_recipients.sql` replaces only the body of `app_typing_recipients`; no
table changes. Its rollback restores the 0057 body:
`crates/db/rollback/0064_typing_recipients.down.sql`.
