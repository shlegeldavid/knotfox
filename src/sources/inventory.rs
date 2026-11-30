//! Shared admission rules for the versioned text inventory.

use std::path::Path;

use serde::{Deserialize, Serialize};

pub(crate) const VERSION: u32 = 2;
pub(crate) const LANGUAGE: &str = "mixed";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Python,
    JavaScript,
    TypeScript,
    Shell,
    Dockerfile,
    Go,
    Rust,
    C,
    Cpp,
    Manifest,
    PlainText,
}

pub(super) fn python_path(path: &str) -> bool {
    Path::new(path).extension().is_some_and(|extension| extension == "py")
}

pub(super) fn path_exclusion(path: &str) -> Option<&'static str> {
    super::policy_exclusion(path).or_else(|| {
        let name = path.rsplit('/').next().unwrap_or(path);
        if matches!(name.to_ascii_lowercase().as_str(), ".npmrc" | ".pypirc" | ".yarnrc.yml")
            || path.split('/').any(|part| part.eq_ignore_ascii_case(".kube"))
            || path.ends_with(".cargo/credentials")
            || path.ends_with(".cargo/credentials.toml")
        {
            Some("credential_file")
        } else {
            matches!(name, ".gitignore" | ".gitattributes" | ".gitmodules" | ".gitkeep")
                .then_some("vcs_metadata")
        }
    })
}

pub(super) fn kind(path: &str) -> Kind {
    let file = path.rsplit('/').next().unwrap_or(path);
    match file {
        "package.json" | "package-lock.json" | "npm-shrinkwrap.json" | "pnpm-lock.yaml"
        | "yarn.lock" | "pyproject.toml" | "uv.lock" | "Pipfile" | "Pipfile.lock"
        | "requirements.txt" | "setup.py" | "setup.cfg" | "Cargo.toml" | "Cargo.lock"
        | "go.mod" | "go.sum" | "compose.yaml" | "compose.yml" | "docker-compose.yaml"
        | "docker-compose.yml" | "knotfox.toml" | ".knotfox.toml" => return Kind::Manifest,
        _ if file == "Dockerfile" || file.starts_with("Dockerfile.") || file.ends_with(".dockerfile") => {
            return Kind::Dockerfile;
        }
        _ => {}
    }
    match Path::new(file).extension().and_then(|extension| extension.to_str()) {
        Some("py" | "pyi") => Kind::Python,
        Some("js" | "jsx" | "mjs" | "cjs") => Kind::JavaScript,
        Some("ts" | "tsx" | "mts" | "cts") => Kind::TypeScript,
        Some("sh" | "bash" | "dash" | "ksh") => Kind::Shell,
        Some("go") => Kind::Go,
        Some("rs") => Kind::Rust,
        Some("c" | "h") => Kind::C,
        Some("cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "C" | "H") => Kind::Cpp,
        _ => Kind::PlainText,
    }
}

pub(super) fn text(bytes: &[u8]) -> bool {
    !bytes.iter().any(|byte| byte.is_ascii_control() && !matches!(byte, b'\t' | b'\n' | b'\r' | 0x0c))
        && std::str::from_utf8(bytes).is_ok()
}
