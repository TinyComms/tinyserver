#!/bin/sh
# Real API/DB device transfer tests. This is component evidence, never native-client certification.
set -eu
: "${TEST_DATABASE_URL_MIGRATE:?set an owned disposable Postgres owner URL with CREATEDB}"
: "${TEST_DATABASE_URL:?set the matching disposable Postgres runtime URL}"
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
run() {
    name=$1
    printf '%s\n' "device-transfer API integration: $name"
    if ! cargo test --locked -p api --test device_transfer "$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    grep -Fq 'running 1 test' "$log"
    grep -Fq "test $name ..." "$log"
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log"
    if grep -Eq '(^|[[:space:]])skipped:' "$log"; then
        echo 'FAIL: database fixture skipped' >&2
        return 1
    fi
}
run device_handoff_mints_independent_session_and_notifies_other_sockets
run device_handoff_grant_is_single_use_and_enforces_pkce
run device_handoff_respects_owner_privacy_switch_at_issue_and_redeem
run device_handoff_fails_if_issuing_session_signed_out_or_user_banned
run device_handoff_is_audited_and_never_logs_grant_or_verifier
run transfer_rendezvous_relays_messages_and_blob_and_cleans_up_on_delete_and_expiry
run transfer_rendezvous_enforces_size_count_rate_limits_and_uniform_404
run transfer_rendezvous_path_token_is_redacted_from_http_logs
printf '%s\n' 'PASS: 8 device-transfer API component tests; native-client proof remains pending.'
