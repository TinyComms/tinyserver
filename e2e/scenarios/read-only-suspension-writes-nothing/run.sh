#!/bin/sh
# The real router and a fresh database per test, never a live community. API evidence only.
set -eu
: "${TEST_DATABASE_URL_MIGRATE:?set a disposable Postgres owner URL with CREATEDB}"
: "${TEST_DATABASE_URL:?set the matching disposable Postgres runtime URL}"
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
run() {
    suite=$1
    name=$2
    printf '%s\n' "$suite API integration: $name"
    if ! cargo test -p api --test "$suite" "$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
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
run e2ee_text a_read_only_suspension_signs_no_proposal_when_a_member_reads_the_conversation
run e2ee_text a_read_only_suspension_signs_no_proposal_when_a_member_reads_the_handshake_log
run passkey a_read_only_suspension_lets_a_member_sign_in_but_nobody_sign_up
run passkey a_read_only_suspension_signs_no_kicked_person_in_with_an_invite
run auth a_read_only_suspension_signs_members_in_but_lets_nobody_join_with_an_invite
run auth a_read_only_suspension_lets_nobody_in_by_the_providers_groups_and_lifts_nobody
run auth a_read_only_suspension_makes_no_sign_up_link_for_an_invite
printf '%s\n' 'PASS: 7 API integration tests; a read-only suspension signs no proposal and makes no member.'
