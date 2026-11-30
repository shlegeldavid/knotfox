CREATE TABLE github_intents (
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    binding_generation TEXT NOT NULL REFERENCES github_bindings(binding_generation),
    trigger_key TEXT NOT NULL CHECK (length(trigger_key) BETWEEN 1 AND 255),
    episode INTEGER NOT NULL CHECK (episode > 0),
    observation_revision INTEGER NOT NULL CHECK (observation_revision > 0),
    repository_id INTEGER NOT NULL CHECK (repository_id > 0),
    pull_request_id INTEGER CHECK (pull_request_id > 0),
    head_repo_id INTEGER CHECK (head_repo_id > 0),
    head_ref TEXT NOT NULL,
    head_sha TEXT CHECK (length(head_sha) = 40),
    base_ref TEXT,
    base_sha TEXT CHECK (length(base_sha) = 40),
    merge_base_sha TEXT CHECK (length(merge_base_sha) = 40),
    synthetic_sha TEXT CHECK (length(synthetic_sha) = 40),
    comparison_reason TEXT,
    lineage TEXT CHECK (length(CAST(lineage AS BLOB)) <= 2097152 AND json_valid(lineage)),
    owned_run_id TEXT UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('active', 'closed', 'draft', 'fork_denied',
        'head_unverified', 'superseded', 'revoked')),
    current INTEGER NOT NULL CHECK (current IN (0, 1)),
    PRIMARY KEY (binding_generation, trigger_key, observation_revision),
    FOREIGN KEY (owned_run_id, project_generation) REFERENCES runs(id, project_generation),
    CHECK (state <> 'active' OR (head_sha IS NOT NULL AND head_repo_id IS NOT NULL)),
    CHECK ((base_ref IS NULL) = (base_sha IS NULL)),
    CHECK (merge_base_sha IS NULL OR base_sha IS NOT NULL)
) STRICT;

CREATE UNIQUE INDEX github_intent_current ON github_intents(binding_generation, trigger_key) WHERE current = 1;
CREATE INDEX github_intent_active_sha ON github_intents(binding_generation, head_sha)
    WHERE current = 1 AND state = 'active';

INSERT INTO github_intents(project_generation, binding_generation, trigger_key, episode,
    observation_revision, repository_id, head_repo_id, head_ref, head_sha, owned_run_id, state, current)
SELECT m.project_generation, m.binding_generation, m.ref, m.revision, m.revision, b.repository_id,
    b.repository_id, m.ref, m.sha, m.owned_run_id,
    CASE WHEN b.enabled = 0 OR b.retired_at IS NOT NULL THEN 'revoked'
         WHEN m.sha IS NULL THEN 'head_unverified' ELSE 'active' END, 1
FROM github_main_observations m JOIN github_bindings b USING (binding_generation);

CREATE TABLE github_reconciliation (
    binding_generation TEXT PRIMARY KEY REFERENCES github_bindings(binding_generation),
    next_at INTEGER NOT NULL,
    stage INTEGER NOT NULL DEFAULT 0 CHECK (stage BETWEEN 0 AND 2),
    tracked_after INTEGER NOT NULL DEFAULT 0,
    open_page INTEGER NOT NULL DEFAULT 1 CHECK (open_page > 0),
    revoked_reason TEXT
) STRICT;
CREATE INDEX github_reconciliation_due ON github_reconciliation(next_at);

CREATE TRIGGER github_fork_opt_out AFTER UPDATE OF forks_enabled ON github_bindings
WHEN NEW.forks_enabled = 0
BEGIN
    UPDATE github_intents SET state = 'revoked' WHERE binding_generation = NEW.binding_generation
      AND current = 1 AND state = 'active' AND head_repo_id <> repository_id;
END;

CREATE VIEW obsolete_github_runs AS
SELECT owned_run_id AS id FROM github_intents WHERE owned_run_id IS NOT NULL
    AND state IN ('superseded', 'revoked');

DROP VIEW retired_github_principals;
CREATE VIEW retired_github_principals AS
SELECT a.id FROM run_principals a
JOIN github_bindings b ON b.binding_generation = a.binding_generation
JOIN projects p ON p.generation = b.project_generation
LEFT JOIN github_reconciliation r ON r.binding_generation = b.binding_generation
WHERE b.enabled = 0 OR b.retired_at IS NOT NULL OR r.revoked_reason IS NOT NULL
    OR p.active = 0 OR p.git_ref IS NOT b.default_ref;
