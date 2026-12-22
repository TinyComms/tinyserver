#!/bin/sh
# The rewrite every image upload goes through, as one unit test on this branch's own code. No
# database, no server process, no client.
set -eu
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
run() {
    name=$1
    printf '%s\n' "image decode budget: $name"
    if ! cargo test -p db --lib "$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    # Cargo succeeds with no matching tests. That is not evidence. Require the named test to
    # have actually completed successfully.
    grep -Fq "running 1 test" "$log"
    grep -Fq "test $name ... ok" "$log"
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log"
}
run media::tests::a_16_bit_png_over_the_byte_budget_is_refused_from_its_header
printf '%s\n' 'PASS: 1 db unit test; no native client proof.'
