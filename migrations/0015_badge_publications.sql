CREATE TABLE badge_publications (
    project_generation TEXT NOT NULL REFERENCES projects(generation),
    kind TEXT NOT NULL CHECK(kind IN ('gate', 'maintainability', 'duplication')),
    handle TEXT NOT NULL UNIQUE CHECK(length(handle) = 32),
    enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 1),
    PRIMARY KEY(project_generation, kind)
) STRICT;
