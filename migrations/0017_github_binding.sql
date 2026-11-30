CREATE TABLE github_bindings (
    binding_generation TEXT PRIMARY KEY NOT NULL CHECK(length(binding_generation) = 32),
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    settings_revision INTEGER NOT NULL CHECK(settings_revision >= 0),
    app_id INTEGER NOT NULL CHECK(app_id > 0),
    installation_id INTEGER NOT NULL CHECK(installation_id > 0),
    repository_id INTEGER NOT NULL CHECK(repository_id > 0),
    full_name TEXT NOT NULL,
    default_ref TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
    forks_enabled INTEGER NOT NULL CHECK(forks_enabled IN (0, 1)),
    boundary_proof TEXT,
    verified_at INTEGER NOT NULL,
    retired_at INTEGER,
    CHECK(retired_at IS NULL OR (enabled = 0 AND forks_enabled = 0)),
    CHECK(forks_enabled = 0 OR boundary_proof IS NOT NULL)
) STRICT;

CREATE UNIQUE INDEX github_bindings_active_project ON github_bindings(project_generation)
    WHERE retired_at IS NULL;
CREATE INDEX github_bindings_active_target ON github_bindings(app_id, installation_id, repository_id)
    WHERE retired_at IS NULL AND enabled = 1;

-- A retired generation is the durable cancellation signal for its automatic consumers.
CREATE TRIGGER github_bindings_retire_registration AFTER UPDATE OF active ON projects
WHEN OLD.active = 1 AND NEW.active = 0
BEGIN
    UPDATE github_bindings SET retired_at = unixepoch(), enabled = 0, forks_enabled = 0
    WHERE project_generation = OLD.generation AND retired_at IS NULL;
END;
