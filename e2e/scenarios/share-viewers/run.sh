#!/bin/sh
# Live screen-share viewer tracking through the SFU and API frame schema. No database needed.
set -eu
cd "$(dirname "$0")/../../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT HUP INT TERM
run() {
    pkg=$1
    kind=$2
    target=$3
    name=$4
    printf '%s\n' "server integration: $pkg $kind $target::$name"
    if [ "$kind" = "--lib" ]; then
        cmd="cargo test -p $pkg --lib $name -- --exact --nocapture --test-threads=1"
    else
        cmd="cargo test -p $pkg --test $target $name -- --exact --nocapture --test-threads=1"
    fi
    if ! sh -c "$cmd" >"$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    grep -Fq "running 1 test" "$log"
    grep -Fq "test $name ... ok" "$log"
    grep -Fq 'test result: ok. 1 passed; 0 failed;' "$log"
    if grep -Eq '(^|[[:space:]])skipped:' "$log"; then
        echo 'FAIL: an integration fixture skipped' >&2
        return 1
    fi
}
run sfu --test share sharer_receives_live_viewer_list_as_peers_watch_and_leave
run api --lib frame live::frame::tests::media_frames_have_their_documented_shape
printf '%s\n' 'PASS: share-viewers SFU + frame tests passed.'
