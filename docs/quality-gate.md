# The quality gate

| When | What runs | Waited for |
| --- | --- | --- |
| Pull request | `check` in `ci.yml`: format, clippy, the tests against a real Postgres | yes, it is the gate |
| Push to `main` | `check` again, and the image `ghcr.io/tinycomms/tinyserver:<sha>` beside it; `:main` moves when both are done | yes, by a deploy |
| Nightly | `fuzz.yml`, every fuzz target for five minutes | no |

A deploy is an agent running `deploy/release-cut.sh` when Justin says so (`AGENTS.md`); nothing
deploys by itself.

## What a change has to keep

- **Older clients keep working** (`docs/server.md`). The server deploys on its own, so the clients
  that matter are the ones people already have, not the ones on a branch.
- A migration (`crates/db/migrations/**`) was run forward on a restore of a production-shaped dump,
  and its rollback is written in the pull request.

## The recording lab

`e2e/` has scenarios that drive a released client against this server (the contract is tinyclient's
[`e2e/README.md`](https://github.com/TinyComms/tinyclient/blob/main/e2e/README.md)). Use one for a
change that only a running client can show. It is not a gate. `deploy/release-cut.sh` prints an
`e2e:` line with the lab's last result for the commit; it blocks only if `e2e/gate.json` says
`"release_proof": "enforce"`.
