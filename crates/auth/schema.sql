-- The tables eyelet-auth reads and writes. An app copies them into a migration of
-- its own, where its other tables can refer to `accounts`. Times are seconds since
-- the Unix epoch. Deleting an account takes its sessions and tokens with it only
-- where foreign keys are on, as sqlx turns them on and the sqlite3 shell does not.

-- A person who signs in, with a password or through the OIDC provider.
CREATE TABLE accounts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    username TEXT UNIQUE,
    -- An argon2id hash in PHC string format; set exactly when `username` is.
    password_hash TEXT,
    oidc_issuer TEXT,
    oidc_subject TEXT,
    -- 1 for the first account, 0 for every later one.
    administrator INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    UNIQUE (oidc_issuer, oidc_subject),
    CHECK ((username IS NULL) = (password_hash IS NULL)),
    CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL))
) STRICT;

-- A browser's sign-in. The cookie carries the token; only its SHA-256 is stored.
CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
) STRICT;

-- An OIDC sign-in between the redirect to the provider and its answer, bound to
-- the browser by a cookie whose SHA-256 is `binding_hash`.
CREATE TABLE oidc_flows (
    binding_hash BLOB PRIMARY KEY,
    state TEXT NOT NULL,
    nonce TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

-- A personal access token: what a script or an agent signs in with. The holder
-- keeps an opaque random secret and the database only its SHA-256; it lasts until
-- it is revoked.
CREATE TABLE access_tokens (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    -- 1 when the token may only read: GET and HEAD.
    read_only INTEGER NOT NULL DEFAULT 0,
    -- Names the app gives meaning to, separated by spaces.
    scopes TEXT,
    created_at INTEGER NOT NULL,
    -- The last request that used it; NULL until one did.
    last_used_at INTEGER
) STRICT;

CREATE INDEX access_tokens_by_account ON access_tokens (account_id);
