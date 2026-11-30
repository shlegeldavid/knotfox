ALTER TABLE runs ADD COLUMN admission_sequence INTEGER;
UPDATE runs SET admission_sequence = rowid;
CREATE UNIQUE INDEX runs_admission_sequence ON runs(admission_sequence);
