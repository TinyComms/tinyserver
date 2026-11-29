# share-viewers

Verifies that when a call member shares their screen, the SFU tracks which peers are actively
subscribed to that share stream and emits `Event::ShareViewers` -> `call.share_viewers` frames
to the sharer as viewers join, leave, or disconnect.

Fails on `main` (which has neither `Event::ShareViewers` nor `Out::CallShareViewers`), passes on
this branch. Older clients ignore the additive `call.share_viewers` frame type.
