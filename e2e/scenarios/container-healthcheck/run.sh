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
    if ! cargo test --locked -p server "--$kind" "$target" "$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    # Cargo succeeds with no matching tests. That is not evidence. Require the named test to have
    # actually completed.
    grep -Fq "running 1 test" "$log"
    grep -Fq "test $name ... ok" "$log"
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log"
}
run test deploy_compose the_server_has_a_health_check_and_the_tunnel_waits_for_it
run bin tinyserver main::tests::the_health_check_reads_the_status_code_of_what_answers
printf '%s\n' 'PASS: 2 tests, the compose files and the probe. No container was started.'
