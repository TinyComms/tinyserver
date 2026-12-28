# password-sign-in

Proves the built-in username and password sign-in, off until the owner allows it:

- an invited person joins with a username and password and signs in again, in any case
- a claim link sets a first password, and a later one replaces it and ends the account's sessions
- a recovery code names the account and sets a new password, once
- each of the owner's choices takes and shows only its own ways to sign in
- the owner is told who a switch would lock out, and is never locked out themself

Fails on a server without `/v1/auth/password/*`, and passes on this branch.
