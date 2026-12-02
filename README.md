# loom

Shared server and UI libraries for Smithy-backed Rust and React applications.

## Crates

- `loom-mcp` (`crates/mcp`): stateless Streamable HTTP MCP endpoint derived from an OpenAPI document and dispatched in-process to a Tower service.
- `loom-auth` (`crates/auth`): drop-in SQLite authentication, OIDC, personal access tokens, Tower middleware (`RequireAuthLayer`), and `/auth/*` HTTP router.

## Packages

- `@loom/auth` (`packages/auth`): typed HTTP client, TanStack Query helpers, `<SignInPage>`, and `<AccessTokensPanel>` built on `linen`.
