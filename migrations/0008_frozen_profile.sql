ALTER TABLE runs ADD COLUMN frozen_policy TEXT CHECK (length(CAST(frozen_policy AS BLOB)) <= 16384);
ALTER TABLE runs ADD COLUMN frozen_policy_digest TEXT CHECK (length(frozen_policy_digest) = 64);
