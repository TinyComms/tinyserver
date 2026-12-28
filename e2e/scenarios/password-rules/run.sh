#!/bin/sh
# The real router and a fresh database per test, never a live community.
set -eu
: "${TEST_DATABASE_URL_MIGRATE:?set a disposable Postgres owner URL with CREATEDB}"
: "${TEST_DATABASE_URL:?set the matching disposable Postgres runtime URL}"
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
for name in \
    the_owner_sets_how_long_and_complex_a_new_password_is \
    links_sent_before_the_pages_moved_still_open
do
    printf '%s\n' "password API integration: $name"
    if ! cargo test -p api --test password "$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
        cat "$log"
        exit 1
    fi
    cat "$log"
    grep -Fq "running 1 test" "$log"
    grep -Fq "test $name ... ok" "$log"
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log"
    if grep -Eq '(^|[[:space:]])skipped:' "$log"; then
        echo 'FAIL: an integration fixture skipped' >&2
        exit 1
    fi
done
printf '%s\n' 'PASS: the owner sets the password rules, the server holds new passwords to them, and old links still open.'
