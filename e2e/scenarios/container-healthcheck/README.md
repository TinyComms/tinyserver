# The server container's health check

Issue [#99](https://github.com/TinyComms/tinyserver/issues/99), finding SB-11. The `tinyserver`
container had no health check, and the tunnel started as soon as the container was started, not
when the server answered.

Run `sh e2e/scenarios/container-healthcheck/run.sh`. It needs no database and starts no
container: it reads the compose files as text and talks to a listener on loopback.

The driver runs these tests by name, each on its own, with `cargo test --locked -p tinyserver`
(the crate in `crates/server`). A `--test` target is given the bare name of its test, as the test
binary knows it; the binary's unit tests are `tests::<name>`. The list below names a test of a file
with the file in front (`deploy_compose::…`); nextest shows that name with the crate before it:

- `deploy_compose::the_server_has_a_health_check_and_the_tunnel_waits_for_it` reads
  `deploy/compose.yml` and `deploy/compose.passkey.yml`. The server service has a `healthcheck`
  whose test is `tinyserver health`, and the tunnel depends on the server with
  `condition: service_healthy`, in both files. The passkey overlay replaces that list, so it has
  to say so with `!override`, and the test asks for it. On the base server the test fails: there
  is no health check, and the tunnel depends on the server by name only.
- `deploy_compose::the_stand_in_for_the_server_brings_a_health_check_that_passes` reads
  `deploy/tests/compose.test.yml`. The stand-in that the tenant checks run in place of the server
  has no `tinyserver` to run, so its check must be another one, and there must be one, since the
  tunnel waits on it.
- `scenario_drivers::every_scenario_driver_names_a_package_of_this_workspace` reads every
  `run.sh` under `e2e/scenarios/` and the name of every crate. This driver once said `-p server`,
  and no crate is named that, so it failed at its first call.
- `tests::the_health_check_reads_the_status_code_of_what_answers` is in the `tinyserver` binary. A
  listener answers `200` and then `503`. The probe sends `GET /health` and returns the status
  code each time.
- `tests::the_health_check_asks_the_loopback_when_the_server_binds_every_interface`: `0.0.0.0` and
  `::` are asked on the loopback of the same family, another address stays as named, unset and
  empty are `127.0.0.1:8080`, and what is not a socket address is refused.
- `tests::the_health_check_passes_a_200_and_names_the_503` runs the whole command against a
  listener that answers `200` and then `503`, told that the server binds every interface.
- `tests::the_health_check_does_not_wait_for_the_end_of_the_answer`: the listener answers `200`
  and keeps the connection open. The probe returns at the status line.
- `tests::the_health_check_reads_a_status_line_even_when_what_follows_is_not_utf8`: bytes that are
  not UTF-8 follow the status line. The probe returns `200`.
- `tests::the_health_check_gives_up_on_a_first_line_that_has_no_end`: the first line is longer
  than the probe reads. It ends with a message that says so.
- `tests::the_health_check_gives_up_when_nothing_answers_in_the_time_allowed`: a port takes the
  connection and never answers. The probe ends within its time with a message that says so.
- `tests::the_health_check_says_so_when_nothing_listens_yet`: the port is not open yet, the most
  common answer during a start. The probe ends with an error.

What the tests do not show: that Compose accepts the files (`docker compose config` was not
run), that the check runs inside a real container, and that `docker compose up -d` waits and
fails as `deploy/README.md` says. That README says too what the check leaves to the host: a
container that is unhealthy is not restarted by Compose on its own.

This is evidence from files and from loopback, not a released client driving the server. No
client is involved. Do not post an aggregate `e2e-proof` from this driver.
