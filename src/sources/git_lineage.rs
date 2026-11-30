//! Bounded path-membership evidence read from an authorized Git acquisition.

use super::{MAX_PATHS, git_rows, inventory, local_branch_ref, normalized_path, valid_oid};
use crate::{Error, Result, digest_parts};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MAX_COMMITS: usize = 64;
pub(super) const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_PARENTS: usize = 32;
const ERROR: Error = Error("git_lineage_unavailable");

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RefRole {
    Default,
    ComparisonOnly,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Commit {
    pub(crate) parents: Vec<String>,
    pub(crate) paths: BTreeSet<String>,
}

impl Commit {
    pub(super) fn parse(bytes: &[u8], tree: &[u8], oid_len: usize) -> Result<Self> {
        let mut parents = Vec::new();
        for line in bytes.split(|byte| *byte == b'\n').take_while(|line| !line.is_empty()) {
            if let Some(id) = line.strip_prefix(b"parent ") {
                let id = std::str::from_utf8(id).map_err(|_| ERROR)?;
                if !valid_oid(id, oid_len) || parents.len() == MAX_PARENTS {
                    return Err(ERROR);
                }
                parents.push(id.to_owned());
            }
        }
        let mut paths = BTreeSet::new();
        for (index, raw) in git_rows(tree).enumerate() {
            if index == MAX_PATHS {
                return Err(ERROR);
            }
            if let Ok(path) = normalized_path(raw)
                && inventory::path_exclusion(path).is_none()
                && !paths.insert(path.to_owned())
            {
                return Err(ERROR);
            }
        }
        Ok(Self { parents, paths })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Capsule {
    pub(crate) version: u32,
    pub(crate) manifest_version: u32,
    pub(crate) registration: String,
    pub(crate) origin: String,
    pub(crate) scope_policy: String,
    pub(crate) ref_authorization: String,
    pub(crate) git_ref: String,
    pub(crate) tip: String,
    pub(crate) selected: String,
    pub(crate) role: RefRole,
    pub(crate) content: String,
    pub(crate) commits: BTreeMap<String, Commit>,
    pub(crate) cutoffs: BTreeSet<String>,
}

impl Capsule {
    pub(super) fn digest(&self) -> Result<String> {
        if self.version != 1
            || self.manifest_version != inventory::VERSION
            || !(local_branch_ref(&self.git_ref)
                || (self.role == RefRole::ComparisonOnly && super::git_remote::pull_head_ref(&self.git_ref)))
            || !valid_oid(&self.tip, self.selected.len())
            || !self.commits.contains_key(&self.selected)
        {
            return Err(ERROR);
        }
        let bytes = serde_json::to_vec(self).map_err(|_| ERROR)?;
        if bytes.len() > MAX_BYTES {
            return Err(ERROR);
        }
        Ok(digest_parts(&[b"git-lineage:v1", &bytes]))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Evidence {
    pub(crate) capsule: Capsule,
    pub(crate) digest: String,
}

impl Evidence {
    pub(super) fn new(capsule: Capsule) -> Result<Self> {
        let digest = capsule.digest()?;
        Ok(Self { capsule, digest })
    }

    pub(crate) fn valid(&self) -> bool {
        self.capsule.digest().is_ok_and(|digest| self.digest == digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_membership_keeps_merge_parents_and_excludes_private_paths() {
        let first = "a".repeat(40);
        let second = "b".repeat(40);
        let commit = format!("tree {first}\nparent {first}\nparent {second}\nauthor fixture\n\nmessage\n");
        let row = Commit::parse(
            commit.as_bytes(), b"app.py\0worker.ts\0.env.fixture\0.gitignore\0", 40,
        ).unwrap();
        assert_eq!(row.parents, [first, second]);
        assert_eq!(row.paths, BTreeSet::from(["app.py".into(), "worker.ts".into()]));
    }
}
