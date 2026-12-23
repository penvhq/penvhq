//! CI has no keychain to keep an approval in and no person to ask. The job
//! names the sha256 of the program instead, and it is compared on every start.
//! The hash comes from the process environment only: no file penv reads in a
//! repository can set it.

use std::ffi::OsString;
use std::path::PathBuf;

use penv_cloud::error::printable;

use super::approval::Approval;
use super::find::{find, repository};
use super::refused;
use crate::env::Env;
use crate::error::CliError;

/// One sha256, or several with commas between.
pub const PINS: &str = "PENV_PROGRAM_SHA256";

pub struct Pinned {
    /// The vendor's name, for a person.
    pub title: String,
    /// The job's PATH.
    pub path: OsString,
    /// The folder whose programs are never used.
    pub repository: PathBuf,
    pub pins: Vec<String>,
}

impl Pinned {
    pub fn here(title: &str, env: &Env) -> Pinned {
        let cwd = std::env::current_dir().unwrap_or_default();
        let pins = env.get(PINS).unwrap_or_default().split(',');
        Pinned {
            title: title.to_string(),
            path: env.get("PATH").unwrap_or_default().into(),
            repository: repository(&cwd),
            pins: pins
                .map(|pin| pin.trim().to_ascii_lowercase())
                .filter(|pin| !pin.is_empty())
                .collect(),
        }
    }

    /// The program on PATH, if a pin names its hash.
    pub fn approval(&self, provider: &str, name: &str) -> Result<Approval, CliError> {
        if self.pins.is_empty() {
            return Err(refused(
                "program_not_allowed",
                format!(
                    "{provider} needs the program {name}, and this CI job pins none. Nothing ran."
                ),
                format!(
                    "Set {PINS} to the sha256 of the {name} you trust, in the CI job's environment."
                ),
            ));
        }
        let found = find(&self.title, name, &self.path, &self.repository)?;
        if !self.pins.contains(&found.sha256) {
            return Err(refused(
                "program_changed",
                format!(
                    "{} has the sha256 {}, which is not the one pinned. Nothing ran.",
                    printable(&found.path.display().to_string()),
                    found.sha256
                ),
                format!(
                    "Install the version of {name} you pinned. The hash differs per version, system and processor."
                ),
            ));
        }
        Ok(Approval {
            program: found.name,
            path: found.path,
            sha256: found.sha256,
        })
    }
}
