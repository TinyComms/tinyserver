#!/bin/sh
# The real router and a fresh database per test, never a live community. API evidence only.
set -eu
: "${TEST_DATABASE_URL_MIGRATE:?set a disposable Postgres owner URL with CREATEDB}"
: "${TEST_DATABASE_URL:?set the matching disposable Postgres runtime URL}"
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
run() {
    name=$1
    printf '%s\n' "media download API integration: $name"
    if ! cargo test --locked -p api --test messages "$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    # Cargo succeeds with no matching tests, and the shared fixture skips without DB URLs.
    # Neither is evidence. Require the named test to have actually completed successfully.
    grep -Fq "running 1 test" "$log"
    grep -Fq "test $name ... ok" "$log"
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log"
    if grep -Eq '(^|[[:space:]])skipped:' "$log"; then
        echo 'FAIL: an integration fixture skipped' >&2
        return 1
    fi
}
run a_download_is_sent_in_pieces_so_no_buffer_holds_the_whole_file
run a_download_waiting_at_its_file_leaves_the_runtime_running
run an_upload_waiting_at_its_file_leaves_the_runtime_running
printf '%s\n' 'PASS: 3 media download API integration tests; no native client proof.'
