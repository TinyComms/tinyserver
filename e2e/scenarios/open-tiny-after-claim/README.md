# open-tiny-after-claim

Proves that the passkey claim page (`/v1/auth/passkey/claim`) ends, once the passkey is made, on a primary **Open Tiny** button whose href is `tinyclient://signin#<TINYSERVER_PUBLIC_URL origin>`, and a quiet **Get Tiny** link to https://tinyclient.io/, under the page's unchanged CSP.

Fails on `main` (the done state is text only) and passes on this branch.
