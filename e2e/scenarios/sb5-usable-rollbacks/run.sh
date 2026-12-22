#!/bin/sh
# The written rollbacks against fresh databases, never a live community. Database evidence only.
set -eu
: "${TEST_DATABASE_URL_MIGRATE:?set an owned disposable Postgres owner URL with CREATEDB}"
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
run() {
    name=$1
    printf '%s\n' "rollback integration: $name"
    if ! cargo test --locked -p db --test rollback "$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    # Cargo succeeds with no matching tests, and a database fixture skips without its URL.
    # Neither is evidence. Require the named test to have actually completed successfully.
    grep -Fq 'running 1 test' "$log"
    grep -Fq "test $name ... ok" "$log"
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log"
    if grep -Eq '(^|[[:space:]])skipped:' "$log"; then
        echo 'FAIL: a database fixture skipped' >&2
        return 1
    fi
}
run rolling_back_0045_leaves_the_schema_its_migration_found
run rolling_back_0049_to_0051_leaves_the_schema_after_0048
run rolling_back_0062_leaves_the_schema_after_0061
run every_down_script_is_one_transaction_and_removes_its_own_record
printf '%s\n' 'PASS: 4 rollback tests, 3 against a real Postgres; no released client drives this.'
