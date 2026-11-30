CREATE TABLE owner_login_codes (
    verifier TEXT PRIMARY KEY NOT NULL CHECK(length(verifier) = 64),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX owner_login_codes_expiry ON owner_login_codes(expires_at);

CREATE TABLE owner_pre_sessions (
    verifier TEXT PRIMARY KEY NOT NULL CHECK(length(verifier) = 64),
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5)
) STRICT;
CREATE INDEX owner_pre_sessions_expiry ON owner_pre_sessions(expires_at);

CREATE TABLE owner_sessions (
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 32),
    verifier TEXT UNIQUE NOT NULL CHECK(length(verifier) = 64),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX owner_sessions_expiry ON owner_sessions(expires_at);
