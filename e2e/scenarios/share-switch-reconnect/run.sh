#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."

# Keep the released client's real room and direct media checks, including its recordings.
# The released probe stops its publisher between tracks. Also exercise a live replacement
# and a signaling gap, which require controlling when a peer accepts the server's answer.
PYTHONIOENCODING=utf-8 sh e2e/scenarios/video-received/run.sh

log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
check_case() {
    name=$1
    shift
    if ! cargo test --locked "$@" "$name" -- --exact --nocapture --test-threads=1 >"$log" 2>&1; then
        tail -n 60 "$log" >&2
        exit 1
    fi
    tail -n 6 "$log"
    if grep -Fq 'skipped:' "$log"; then
        echo 'A required fixture was skipped.' >&2
        exit 1
    fi
    grep -Fq "test $name " "$log"
    grep -Fq "test result: ok. 1 passed; 0 failed;" "$log"
}
check_case switching_from_share_to_an_unready_camera_releases_the_share -p sfu --test multi_video
check_case live::hub::tests::the_sharer_regains_only_the_latest_viewers_for_the_current_share -p api --lib
check_case a_direct_sharer_recovers_the_current_viewer_list_after_a_socket_gap -p api --test media
check_case back_to_back_calls_can_toggle_both_tracks_and_leave -p api --test media
check_case rapid_offers_get_slow_down -p api --test media
