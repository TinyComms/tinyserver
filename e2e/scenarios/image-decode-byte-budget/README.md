# The image-decode byte budget

Run `sh e2e/scenarios/image-decode-byte-budget/run.sh`. It needs the Rust toolchain on the
checkout and nothing else: no database, no server process, no client. The driver runs one unit
test of `crates/db/src/media.rs` by name, the rewrite that `POST /v1/media` sends every image
through, and fails unless that one test ran and passed.

The test builds a solid 6000×6000 16-bit RGBA PNG: 36 million pixels, inside the 40 million
pixel cap, and on the wire under the 8 MiB an image may be by default. Decoded, `image` holds
8 bytes for each of its pixels, 288,000,000 bytes, where the byte cap allows 268,435,456
(256 MiB). `rewrite_raster` must refuse it with `unsupported_media`, the error the route answers
`415`, from the header and before any pixel is decoded. On the base server the scenario fails:
the byte cap counted 4 bytes a pixel, 144,000,000, let the image through, and the test finds it
rewritten. A 16-bit image inside the byte cap must still be rewritten.

This is a unit test. It does not certify a released tinyclient on any platform: no client can
tell this `415` from any other, the cap is the server's, and older clients already handle
`415 unsupported_media`. It proves the refusal, not the memory: no running container's peak was
measured. Do not post an aggregate `e2e-proof` from this driver.
