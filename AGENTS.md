# AGENTS.md

eyelet is the way into a small Rust server: `eyelet-auth` signs people in, and `eyelet-mcp` offers the server's API to agents. [README.md](README.md) holds the contract an app relies on: the routes, the tags and the limits.

## Rules

- **eyelet is generic.** It holds only what an app that shares nothing with another app but these two jobs could use. No product's nouns, defaults or sample data enter it.
- **Add only what an app uses.** No option, export or setting without a caller; delete one whose last caller is gone.
- **Greenfield.** No deprecated paths, aliases or compatibility shims. Mark a change an app must follow as breaking (`feat!:` and a `BREAKING CHANGE:` footer saying what the app changes).
- Prefer the platform or an established crate to our own code, and read its source for the version in use before relying on it. A comment says why where our own code stays.
- The crates do not depend on each other, and neither depends on how an app generates its server.
- An app owns its database. `crates/auth/schema.sql` is what the code expects; a change to it is breaking, and its footer holds the SQL an app adds to a migration.
- **This repository is public.** Write for a stranger. Nothing in the tree, commit messages or issues may describe the maintainer's environment, other projects or people. Use reserved example domains (`example.test`) and invented names, and read the diff with that reader in mind before committing.

## Security

These hold on every path:

- Only hashes of passwords, sessions and tokens are stored, and no secret reaches a log, an error or `Debug`.
- An unknown username costs a caller as much time as a wrong password and answers the same.
- A request with a bearer token never falls back to a session, and a cookie never reaches the API through the MCP endpoint.
- An OIDC sign-in finishes once, in the browser that started it, with an answer that verifies.

## Checks

The flake owns the toolchain; run commands in `nix develop`.

| Command | Does |
|---|---|
| `cargo test` | Every test, and the examples in the documentation |
| `nix flake check` | Everything CI runs, on x86-64 Linux: tests, clippy, documentation and formatting |

Tests own their clock and their OIDC provider. Assert what an app or a client sees, against expectations from the contract or a specification.

## Commits and releases

Commits are `type(scope): imperative subject`, with `auth` or `mcp` as the scope where one crate changes. Release Please keeps a pull request open from the `feat`, `fix`, `perf` and breaking commits since the last release: before 1.0, a breaking change bumps the minor version and anything else the patch version. Merging it, with a rebase, tags `vX.Y.Z` once Check passes on that merge. Until the tag exists, no other release pull request opens. If Check fails there, re-run it; if it cannot pass, tag a later commit by hand and take the `autorelease: pending` label off the merged pull request. `CHANGELOG.md` is its own; nobody edits it by hand.

Prose states what is true now: no em dashes, attribution trailers, filler or change history.
