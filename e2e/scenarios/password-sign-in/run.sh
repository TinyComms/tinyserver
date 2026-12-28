#!/bin/sh
# The real router and a fresh database per test, never a live community.
set -eu
: "${TEST_DATABASE_URL_MIGRATE:?set a disposable Postgres owner URL with CREATEDB}"
: "${TEST_DATABASE_URL:?set the matching disposable Postgres runtime URL}"
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
for name in \
    an_invited_person_joins_with_a_password_and_signs_in_again_in_any_case \
    a_claim_link_sets_a_first_password_and_a_later_one_replaces_it \
    a_recovery_code_names_the_account_and_sets_a_new_password_once \
    each_choice_takes_only_its_own_ways_and_shows_only_them \
    the_owner_is_told_who_a_switch_locks_out_and_is_never_locked_out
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
printf '%s\n' 'PASS: joining, signing in, claim links, recovery codes and the owner'"'"'s choice work with a username and password.'
