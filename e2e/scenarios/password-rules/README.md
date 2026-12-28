# password-rules

- the owner, and nobody else, sets the least length of a new password and what it must hold
- the sign-in pages say those rules, and the server refuses a password that breaks them
- a password from before a change still signs in
- links are `/claim#…` and `/signin?state=…`, and the addresses sent out before still open

Fails on a server without `password_rules` in `/v1/setup`, and passes on this branch.
