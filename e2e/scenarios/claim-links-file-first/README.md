# auth claim-links makes its file before the first link

Run `sh e2e/scenarios/claim-links-file-first/run.sh`. It needs no database and no
server process: its three tests are unit tests of the server binary
(`crates/server/src/auth_cmd.rs`), with a scripted stand-in that records each call for the minting that
`db::mint_claim` does.

Minting a link replaces that member's older one at once, and the new token is
written only to the file `--out` names. On the base the command makes every link
first and opens that file last, so the first two tests fail: an output file that
already exists, or that cannot be made, ends the command with an error after a
link was made for every chosen member, each written nowhere. The third fails as
well: when making the second link fails, the first is in no file. With the branch
the file is made before the first link and each row is written as its link is
made, so the first two tests see no link made and the third finds the first link
in the file. On `main` none of the three tests exists, and the driver requires
each named test to have run.

This is unit-test evidence for an operator command. It does not certify a
released tinyclient on any platform: no released client has `tinyserver auth`,
and nothing on the wire changes. It does not run the real binary against a
database.
