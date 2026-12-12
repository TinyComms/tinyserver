# Screen switching and viewer recovery

Run `sh e2e/scenarios/share-switch-reconnect/run.sh` with the same disposable database
and release checkout as [video-received](../video-received/README.md). The released
desktop clients send and decode a moving screen and a camera, first in a room and
then in a direct call. Both sides use synthetic sessions. The lab records that leg.

Tinyclient v0.2.102 decodes the camera, but its media process omits watched cameras
from the stream list. Its probe stops at `room-Camera: viewer's decode session is
missing` after the moving camera frames. Until the fix ships, use the released
driver with `TINYCLIENT_TEST_MEDIAD` pointing to the matching executable from
`TinyComms/tinyclient` branch `feature/317-tiny-video-stage`. Record that override
in the pull request under the [paired-client rule](../../../docs/quality-gate.md).
The probe still requires every original motion, stream and stop check.

The released driver stops the old publisher before switching. The server checks cover
the transition conditions it cannot force.

- A loopback client leaves the screen running and delays accepting the camera answer.
  The receiving slot and the screen's viewer list must clear before the camera sends
  a frame. The replacement must start on a keyframe.
- A group call's sharer loses the signaling socket while the viewer list changes. Only the device
  that held the seat gets the newest list, including an empty list. Starting another
  share must discard the previous viewers.
- In a direct call over actual WebSockets, the presenting device reconnects once with
  its peer still watching and again after the peer pauses video. Both snapshots must
  name the same direct call and show the current viewers.
- A caller starts and stops both video tracks in two consecutive calls on one socket.
  The earlier server could refuse the hangup or next join with `slow_down`. A burst of
  malformed offers must still hit the offer limit while leaving remains available.

With the regression cases applied to the previous server, the old share remains in
the slot and the reconnected socket gets no viewer snapshot. The driver fails on
either regression or a missing test.
