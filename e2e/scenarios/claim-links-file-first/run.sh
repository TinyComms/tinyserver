#!/bin/sh
# The server binary's unit tests for `auth claim-links`, with a scripted stand-in that records each call for the
# minting. No database and no server process: the real router is not in them.
set -eu
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
run() {
    name=$1
    printf '%s\n' "claim links unit: auth_cmd::tests::$name"
    if ! cargo test -p tinyserver --bin tinyserver "auth_cmd::tests::$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    # Cargo succeeds with no matching tests. That is not evidence. Require the named test to
    # have actually completed successfully.
    grep -Fq "running 1 test" "$log"
    grep -Fq "test auth_cmd::tests::$name ... ok" "$log"
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log"
}
run no_link_is_made_while_the_output_file_already_exists
run no_link_is_made_while_the_output_file_cannot_be_made
run a_link_that_fails_partway_keeps_the_links_before_it_in_the_file
printf '%s\n' 'PASS: 3 auth claim-links unit tests; no native client proof.'
