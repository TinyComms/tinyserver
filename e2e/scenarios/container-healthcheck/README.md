# The server container's health check

Issue [#99](https://github.com/TinyComms/tinyserver/issues/99), finding SB-11. The `tinyserver`
container had no health check, and the tunnel started as soon as the container was started, not
when the server answered.

Run `sh e2e/scenarios/container-healthcheck/run.sh`. It needs no database and starts no
container: it reads the compose files as text and talks to a listener on loopback.

The driver runs two tests by name:

- `deploy_compose::the_server_has_a_health_check_and_the_tunnel_waits_for_it` reads
  `deploy/compose.yml` and `deploy/compose.passkey.yml`. The server service has a `healthcheck`
  whose test is `tinyserver health`, and the tunnel depends on the server with
  `condition: service_healthy`, in both files, because the passkey overlay replaces that list. On
  the base server the test fails: there is no health check, and the tunnel depends on the server
  by name only.
- `main::tests::the_health_check_reads_the_status_code_of_what_answers` starts a listener that
  answers `200` and, the second time, `503`. The probe sends `GET /health` and returns the status
  code each time.

What the tests do not show: that Compose accepts the files (`docker compose config` was not
run), and that the check runs inside a real container. The README under `deploy/` says what the
check does and what it leaves to the host: a container that is unhealthy is not restarted by
Compose on its own.

This is evidence from files and from loopback, not a released client driving the server. No
client is involved. Do not post an aggregate `e2e-proof` from this driver.
