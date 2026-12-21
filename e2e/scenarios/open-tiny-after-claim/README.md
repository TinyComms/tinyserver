# open-tiny-after-claim

Proves that the passkey claim page (`/v1/auth/passkey/claim`) ends, once the passkey is made, on a primary **Open Tiny** button whose href is `tinyclient://signin#<TINYSERVER_PUBLIC_URL origin>`, and a quiet **Get Tiny** link to https://tinyclient.io/, under the page's unchanged CSP.

It also proves that both that step and the server's own address (`/`) show the address to add in Tiny by hand, for when the button opens nothing, and that `/` is a page with the same button rather than a 404.

Fails on a server whose claim page shows no address and whose `/` is a 404, and passes on this branch.
