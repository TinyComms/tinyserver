#!/bin/sh
# The compose files as text, and the probe against a listener on loopback. No container is
# started and no community is touched.
set -eu
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
run() {
    kind=$1
    target=$2
    name=$3
    printf '%s\n' "container health check: $target $name"
    # The crate in crates/server is `tinyserver`, and a unit test of a binary is `tests::<name>`:
    # the crate's own name is not part of it.
    if ! cargo test --locked -p tinyserver "--$kind" "$target" "$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    # Cargo succeeds with no matching tests. That is not evidence. Require the named test to have
    # actually completed.
    grep -Fq "running 1 test" "$log" || { echo "FAIL: not exactly one test ran for $target $name" >&2; return 1; }
    grep -Fq "test $name ... ok" "$log" || { echo "FAIL: $target $name did not pass" >&2; return 1; }
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log" || { echo "FAIL: the result line of $target $name is missing" >&2; return 1; }
}
run test deploy_compose the_server_has_a_health_check_and_the_tunnel_waits_for_it
run test deploy_compose the_stand_in_for_the_server_brings_a_health_check_that_passes
run test scenario_drivers every_scenario_driver_names_a_package_of_this_workspace
run bin tinyserver tests::the_health_check_reads_the_status_code_of_what_answers
run bin tinyserver tests::the_health_check_asks_the_loopback_when_the_server_binds_every_interface
run bin tinyserver tests::the_health_check_passes_a_200_and_names_the_503
run bin tinyserver tests::the_health_check_does_not_wait_for_the_end_of_the_answer
run bin tinyserver tests::the_health_check_reads_a_status_line_even_when_what_follows_is_not_utf8
run bin tinyserver tests::the_health_check_gives_up_on_a_first_line_that_has_no_end
run bin tinyserver tests::the_health_check_gives_up_when_nothing_answers_in_the_time_allowed
run bin tinyserver tests::the_health_check_says_so_when_nothing_listens_yet
printf '%s\n' 'PASS: 11 tests, the compose files and the probe. No container was started.'
