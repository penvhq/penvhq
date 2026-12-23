//! What a person allowed, kept in the OS keychain: a file could be forged by
//! whoever can write the person's files.

use std::path::PathBuf;

use penv_cloud::error::printable;
use penv_cloud::{Keychain, Keyring};
use penv_providers::Spec;
use serde_json::{Value, json};

use super::find::{self, Found};
use super::{refused, supported};
use crate::error::CliError;

/// One allowed program, under the provider's word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub program: String,
    /// The real file, not the link PATH led to.
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    NotAllowed,
    Allowed(Approval),
    /// The file at the allowed path is another one now, or gone.
    Changed(Approval),
}

/// Where approvals are kept. `None` on a machine without a keychain.
pub fn keychain() -> Option<Keyring> {
    Keyring::open("program")
}

/// Allows `found` for the provider, in place of what was allowed before. Only a
/// person may ask for this: the caller refuses a coding agent first. `pinned` is
/// the sha256 given with `--program`.
pub fn approve(
    store: &dyn Keychain,
    provider: &str,
    found: &Found,
    pinned: Option<&str>,
) -> Result<Approval, CliError> {
    supported()?;
    if let Some(pinned) = pinned
        && !pinned.eq_ignore_ascii_case(&found.sha256)
    {
        return Err(refused(
            "program_changed",
            format!(
                "{} has the sha256 {}, and --program names another. Nothing was allowed.",
                printable(&found.path.display().to_string()),
                found.sha256
            ),
            format!(
                "Install the version of {} you pinned. The hash differs per version, system and processor.",
                found.name
            ),
        ));
    }
    let Some(path) = found.path.to_str() else {
        return Err(refused(
            "program_path",
            format!(
                "The path of {} is not valid text, so penv cannot keep it.",
                found.name
            ),
            "Install it in another folder.",
        ));
    };
    if !store.usable() {
        return Err(no_keychain());
    }
    let kept = json!({"program": found.name, "path": path, "sha256": found.sha256});
    let set = store.set(provider, &kept.to_string());
    set.map_err(|_| no_keychain())?;
    Ok(Approval {
        program: found.name.clone(),
        path: found.path.clone(),
        sha256: found.sha256.clone(),
    })
}

fn no_keychain() -> CliError {
    refused(
        "no_keychain",
        "penv keeps an allowed program in the system's keychain, and could not write to it here."
            .into(),
        "Unlock the system's password store, then run this again.",
    )
}

/// Whether there was an approval to take away.
pub fn forget(store: &dyn Keychain, provider: &str) -> Result<bool, CliError> {
    let had = store.get(provider).map_err(|_| unread())?.is_some();
    store.delete(provider).map_err(|_| unread())?;
    Ok(had)
}

/// What is allowed for a provider, and whether that file is still the same.
pub fn status(store: &dyn Keychain, provider: &str, program: &str) -> Result<Status, CliError> {
    Ok(match read(store, provider, program)? {
        None => Status::NotAllowed,
        Some(approval) if find::allowed(&approval, provider).is_ok() => Status::Allowed(approval),
        Some(approval) => Status::Changed(approval),
    })
}

/// An approval of another program, or one that cannot be read, is none.
fn read(store: &dyn Keychain, provider: &str, program: &str) -> Result<Option<Approval>, CliError> {
    let kept = store.get(provider).map_err(|_| unread())?;
    let kept = kept.and_then(|text| serde_json::from_str::<Value>(&text).ok());
    let approval = kept.and_then(|kept| {
        let text = |name: &str| Some(kept.get(name)?.as_str()?.to_string());
        Some(Approval {
            program: text("program")?,
            path: text("path")?.into(),
            sha256: text("sha256")?,
        })
    });
    Ok(approval.filter(|approval| approval.program == program))
}

fn unread() -> CliError {
    refused(
        "keychain",
        "penv could not read the system's keychain, where allowed programs are kept. Nothing ran."
            .into(),
        "Unlock the system's password store, then run this again.",
    )
}

pub(super) fn needed(
    store: &dyn Keychain,
    provider: &str,
    program: &str,
) -> Result<Approval, CliError> {
    read(store, provider, program)?.ok_or_else(|| {
        refused(
            "program_not_allowed",
            format!(
                "{provider} needs the program {program}, and no one has allowed it here. Nothing ran."
            ),
            format!("Ask the person to run `penv provider add {provider}` in their own terminal."),
        )
    })
}

/// What a person reads before allowing a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Described {
    pub title: String,
    pub found: Found,
    /// The command, with `<project>` where that part of the address goes.
    pub runs: String,
    /// The variables it is given.
    pub gets: Vec<String>,
    /// Each setting that is set, with its value: one may choose the host.
    pub settings: Vec<(String, String)>,
}

/// `None` for a provider that starts no program.
pub fn describe(
    spec: &Spec,
    found: Found,
    env: impl Fn(&str) -> Option<String>,
) -> Option<Described> {
    let starts = spec.starts()?;
    let words = [starts.name].into_iter().chain(starts.args);
    let settings = spec.settings.iter().filter_map(|var| {
        let value = env(&var.env).filter(|value| !value.is_empty())?;
        Some((var.env.clone(), printable(&value)))
    });
    Some(Described {
        title: spec.title.clone(),
        found,
        runs: words.collect::<Vec<_>>().join(" "),
        gets: starts.gets,
        settings: settings.collect(),
    })
}

impl Described {
    /// The text above "Allow it on this machine?".
    pub fn lines(&self) -> Vec<String> {
        let path = |path: &std::path::Path| printable(&path.display().to_string());
        let (at, real) = (path(&self.found.at), path(&self.found.path));
        let program = if at == real {
            real
        } else {
            format!("{at} -> {real}")
        };
        let mut lines = vec![
            format!("{} is read by a program, not over HTTPS.", self.title),
            format!("  program  {program}"),
            format!("  sha256   {}", self.found.sha256),
            "           penv checks this one file, not what it loads or starts.".into(),
            format!("  runs     {}", self.runs),
            format!("  gets     {}", self.gets.join(" ")),
        ];
        let settings = self.settings.iter();
        lines.extend(settings.map(|(name, value)| format!("  setting  {name}={value}")));
        lines.extend(
            [
                "It runs as you. It can read your files and send what it gets anywhere. penv cannot stop that.",
                "Any repository you run penv in can ask it for any address.",
            ]
            .map(String::from),
        );
        lines
    }
}
