ALTER TABLE github_checks ADD COLUMN retry_queued_at INTEGER;
ALTER TABLE github_checks ADD COLUMN sending_queued_at INTEGER;
ALTER TABLE github_checks ADD COLUMN token_refreshed INTEGER NOT NULL DEFAULT 0 CHECK (token_refreshed IN (0, 1));
ALTER TABLE github_checks ADD COLUMN disable_successor TEXT REFERENCES github_bindings(binding_generation);
ALTER TABLE github_checks ADD COLUMN sending_closed_count INTEGER CHECK (sending_closed_count >= 0);
ALTER TABLE github_checks ADD COLUMN annotation_repair TEXT CHECK (json_valid(annotation_repair));
ALTER TABLE github_checks ADD COLUMN server_not_before INTEGER;
