# Device transfer: API component evidence

Run `sh e2e/scenarios/device-transfer/run.sh` with both
`TEST_DATABASE_URL_MIGRATE` and `TEST_DATABASE_URL` pointing to an owned,
disposable Postgres initialized with `docker/postgres/init/01-roles.sh`.
The owner needs CREATEDB; each executed test creates and drops its own database.
Missing credentials, empty filters and skipped database fixtures fail the driver.
Main without the feature has no `device_transfer` test target and fails the driver.

The eight API tests drive the real routes from
`docs/superpowers/specs/2026-11-29-device-transfer-design.md` section 7:

- session handoff: an independent PKCE-bound session for the new device, the
  `session.handoff_added` alert on the person's live sockets, single use right or
  wrong, the owner's `device_handoff` switch at issue and at redeem, revocation by
  sign-out (everywhere or of the issuing session), kick and ban, the audit rows,
  and log canaries for the grant, the verifier, the challenge and the new token;
- the rendezvous relay: opaque messages and a ranged blob by capability token
  alone, waiting reads, deletion by token or by the creator's id, expiry and the
  sweep (orphan files too), one mailbox per person, size and count caps, the
  per-person and per-client limits, the uniform `404`, and log canaries for the
  token, the id and every relayed byte.

Migration `0061_device_transfer.sql` adds three tables that `app_runtime` cannot
touch, `SECURITY DEFINER` functions for every read and write, and
`server_settings.device_handoff` (default on). `crates/db/rollback/0061_device_transfer.down.sql`
undoes it without touching any other table; blob files under
`{upload_dir}/transfer/` are ephemeral and may be deleted by hand.

This does not certify the tinyclient transfer engine, its LAN or offline
transports, its cryptography, or an installed app. No aggregate lab status is posted.
