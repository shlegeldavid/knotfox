CREATE TABLE github_checks (
    app_id INTEGER NOT NULL,
    repository_id INTEGER NOT NULL,
    head_sha TEXT NOT NULL CHECK (length(head_sha) = 40),
    external_id TEXT NOT NULL UNIQUE CHECK (length(external_id) = 64),
    check_run_id INTEGER CHECK (check_run_id > 0),
    binding_generation TEXT NOT NULL REFERENCES github_bindings(binding_generation),
    desired_revision INTEGER NOT NULL CHECK (desired_revision > 0),
    desired_queued_at INTEGER NOT NULL,
    desired_hash TEXT NOT NULL CHECK (length(desired_hash) = 64),
    desired_payload TEXT NOT NULL CHECK (json_valid(desired_payload)),
    applied_revision INTEGER NOT NULL DEFAULT 0 CHECK (applied_revision BETWEEN 0 AND desired_revision),
    run_id TEXT REFERENCES runs(id),
    assessment_id TEXT CHECK (length(assessment_id) = 64 AND run_id IS NOT NULL),
    applied_assessment_id TEXT CHECK (length(applied_assessment_id) = 64),
    send_phase TEXT NOT NULL DEFAULT 'idle' CHECK (send_phase IN ('idle', 'post', 'patch')),
    sending_revision INTEGER,
    sending_payload TEXT CHECK (json_valid(sending_payload)),
    annotation_manifest TEXT CHECK (json_valid(annotation_manifest)),
    lease_token TEXT,
    lease_until INTEGER,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER,
    last_reason TEXT,
    delivery_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (delivery_status IN ('pending', 'sending', 'applied', 'failed', 'ambiguous', 'exhausted')),
    PRIMARY KEY (app_id, repository_id, head_sha),
    CHECK ((lease_token IS NULL) = (lease_until IS NULL)),
    CHECK ((send_phase = 'idle') = (sending_revision IS NULL AND sending_payload IS NULL))
) STRICT;

CREATE INDEX github_checks_send ON github_checks (app_id, next_attempt_at, desired_queued_at)
    WHERE delivery_status = 'pending';

-- A nonce changes even when a key disappears and is later enqueued again.
CREATE TABLE github_check_reconcile (
    app_id INTEGER NOT NULL,
    repository_id INTEGER NOT NULL,
    head_sha TEXT NOT NULL,
    nonce BLOB NOT NULL DEFAULT (randomblob(16)),
    probe_after INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (app_id, repository_id, head_sha)
) STRICT;

ALTER TABLE github_intents ADD COLUMN check_diff TEXT
    CHECK (length(CAST(check_diff AS BLOB)) <= 131072 AND json_valid(check_diff));

CREATE INDEX github_intent_check_head ON github_intents(repository_id, head_sha) WHERE head_sha IS NOT NULL;

CREATE VIEW github_check_intent_keys AS
SELECT b.app_id, b.repository_id, i.head_sha, i.owned_run_id, i.project_generation
FROM github_intents i JOIN github_bindings b USING (binding_generation)
WHERE i.head_sha IS NOT NULL;

INSERT OR IGNORE INTO github_check_reconcile(app_id, repository_id, head_sha)
SELECT app_id, repository_id, head_sha FROM github_check_intent_keys WHERE owned_run_id IS NOT NULL;

CREATE TRIGGER github_check_intent_created AFTER INSERT ON github_intents
WHEN NEW.state = 'active' AND NEW.head_sha IS NOT NULL
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT app_id, repository_id, NEW.head_sha FROM github_bindings WHERE binding_generation = NEW.binding_generation
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;

CREATE TRIGGER github_check_intent_changed AFTER UPDATE OF current, state, owned_run_id, check_diff ON github_intents
WHEN NEW.head_sha IS NOT NULL AND (OLD.state = 'active' OR NEW.state = 'active')
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT app_id, repository_id, NEW.head_sha FROM github_bindings WHERE binding_generation = NEW.binding_generation
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;

CREATE TRIGGER github_check_run_changed AFTER UPDATE OF state ON runs
WHEN OLD.state <> NEW.state
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT app_id, repository_id, head_sha FROM github_check_intent_keys WHERE owned_run_id = NEW.id
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;

CREATE TRIGGER github_check_assessment_created AFTER INSERT ON assessment_revisions
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT app_id, repository_id, head_sha FROM github_check_intent_keys WHERE owned_run_id = NEW.run_id
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;

CREATE TRIGGER github_check_coverage_created AFTER INSERT ON coverage_selection
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT k.app_id, k.repository_id, k.head_sha FROM github_check_intent_keys k JOIN runs r ON r.id = k.owned_run_id
    WHERE r.project_generation = NEW.project_generation AND r.snapshot_digest = NEW.snapshot_digest
        AND r.git_ref = NEW.canonical_scope
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;

CREATE TRIGGER github_check_coverage_changed AFTER UPDATE OF evidence_id ON coverage_selection
WHEN NEW.evidence_id IS NOT OLD.evidence_id
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT k.app_id, k.repository_id, k.head_sha FROM github_check_intent_keys k JOIN runs r ON r.id = k.owned_run_id
    WHERE r.project_generation = NEW.project_generation AND r.snapshot_digest = NEW.snapshot_digest
        AND r.git_ref = NEW.canonical_scope
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;

CREATE TRIGGER github_check_baseline_selected AFTER UPDATE OF revision ON project_baselines
WHEN OLD.revision <> NEW.revision
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT app_id, repository_id, head_sha FROM github_check_intent_keys
    WHERE project_generation = NEW.project_generation AND owned_run_id IS NOT NULL
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;

CREATE TRIGGER github_check_baseline_ready AFTER UPDATE OF evidence_digest ON baseline_rechecks
WHEN OLD.evidence_digest IS NOT NEW.evidence_digest
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT app_id, repository_id, head_sha FROM github_check_intent_keys
    WHERE project_generation = NEW.project_generation AND owned_run_id IS NOT NULL
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;

CREATE TRIGGER github_check_binding_changed AFTER UPDATE OF enabled, retired_at, settings_revision ON github_bindings
WHEN OLD.enabled <> NEW.enabled OR OLD.retired_at IS NOT NEW.retired_at OR OLD.settings_revision <> NEW.settings_revision
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT DISTINCT app_id, repository_id, head_sha FROM github_check_intent_keys
    WHERE app_id = NEW.app_id AND repository_id = NEW.repository_id AND project_generation = NEW.project_generation
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;

CREATE TRIGGER github_check_binding_revoked AFTER UPDATE OF revoked_reason ON github_reconciliation
WHEN OLD.revoked_reason IS NOT NEW.revoked_reason
BEGIN
    INSERT INTO github_check_reconcile(app_id, repository_id, head_sha)
    SELECT b.app_id, b.repository_id, i.head_sha FROM github_intents i JOIN github_bindings b USING (binding_generation)
    WHERE i.binding_generation = NEW.binding_generation AND i.head_sha IS NOT NULL
    ON CONFLICT (app_id, repository_id, head_sha) DO UPDATE SET nonce = excluded.nonce;
END;
