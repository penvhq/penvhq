//! Private providers a person added on this machine: a copy of the folder in
//! penv's own configuration folder, and its digest in the OS keychain. A copy
//! whose digest differs is refused, since whoever can write the person's files
//! could change it.

use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use penv_cloud::{Keychain, Keyring, NoKeychain};
use penv_providers::{Folder, Spec, bad_name};
use sha2::{Digest, Sha256};

use crate::error::{CliError, Exit};
use crate::files::{show, write_private_file};

/// The most text a folder may hold. The largest one penv ships has a tenth.
const MOST: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct Added {
    /// `None` on a system that names no configuration folder.
    root: Option<PathBuf>,
    digests: Rc<dyn Keychain>,
}

impl Added {
    pub fn new(root: Option<PathBuf>, digests: Rc<dyn Keychain>) -> Added {
        Added { root, digests }
    }

    pub fn here() -> Added {
        let root = crate::files::config_dir().map(|dir| dir.join("providers"));
        let digests: Rc<dyn Keychain> = match Keyring::open("provider") {
            Some(store) => Rc::new(store),
            None => Rc::new(NoKeychain),
        };
        Added::new(root, digests)
    }

    /// Where a provider's copy is, or would be. A name is checked before it
    /// becomes part of a path.
    fn place(&self, slug: &str) -> Option<PathBuf> {
        let good = bad_name(slug).is_none();
        good.then(|| self.root.as_ref().map(|root| root.join(slug)))?
    }

    /// The names here that no provider penv ships has.
    pub fn slugs(&self) -> Vec<String> {
        let entries = self.root.as_ref().and_then(|root| fs::read_dir(root).ok());
        let entries = entries.into_iter().flatten().flatten();
        let mut slugs: Vec<String> = entries
            .filter(|entry| entry.path().is_dir())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|slug| bad_name(slug).is_none() && Folder::built_in(slug).is_none())
            .collect();
        slugs.sort();
        slugs
    }

    /// The copy of `slug`, if it is the one a person added. `None`: there is none.
    pub fn folder(&self, slug: &str) -> Result<Option<Folder>, CliError> {
        let Some(at) = self.place(slug).filter(|at| at.is_dir()) else {
            return Ok(None);
        };
        let again = "Ask the person to run `penv provider add <folder>` with it again, in their own terminal.";
        let kept = self.digests.get(slug).map_err(|_| unread())?;
        let Some(kept) = kept else {
            return Err(refused(
                "provider_not_allowed",
                format!(
                    "{} holds a provider no one added on this machine. Nothing was sent.",
                    show(&at)
                ),
                again,
            ));
        };
        let folder = read(&at).ok().map(|folder| Folder {
            slug: slug.to_string(),
            ..folder
        });
        // Only `add` writes the keychain, and it refuses a folder with Run.
        match folder.filter(|folder| digest(folder) == kept && starts_nothing(folder)) {
            Some(folder) => Ok(Some(folder)),
            None => Err(refused(
                "provider_changed",
                format!(
                    "{} is not the definition of {slug} that was added. Nothing was sent.",
                    show(&at)
                ),
                again,
            )),
        }
    }

    /// Whether `add` can keep anything, asked before a person is.
    pub fn usable(&self) -> Result<(), CliError> {
        match self.digests.usable() && self.root.is_some() {
            true => Ok(()),
            false => Err(no_keychain()),
        }
    }

    /// Copies the folder in place of an earlier copy. The caller asked a person.
    pub fn add(&self, folder: &Folder) -> Result<PathBuf, CliError> {
        self.usable()?;
        let at = self.place(&folder.slug).ok_or_else(no_keychain)?;
        let failed = |error: std::io::Error| {
            CliError::new(
                "unwritable_file",
                format!("{} could not be written: {error}.", show(&at)),
                "Check the directory and its permissions.",
            )
        };
        let new = at.with_file_name(format!(".{}.{}", folder.slug, std::process::id()));
        let copy = || {
            let _ = fs::remove_dir_all(&new);
            for (path, text) in &folder.files {
                let path = new.join(path);
                fs::create_dir_all(path.parent().unwrap_or(&new)).map_err(failed)?;
                write_private_file(&path, text)?;
            }
            if at.exists() {
                fs::remove_dir_all(&at).map_err(failed)?;
            }
            fs::rename(&new, &at).map_err(failed)
        };
        copy().inspect_err(|_| {
            let _ = fs::remove_dir_all(&new);
        })?;
        let kept = self.digests.set(&folder.slug, &digest(folder));
        kept.map_err(|_| no_keychain())?;
        Ok(at)
    }

    /// Whether there was one to remove.
    pub fn remove(&self, slug: &str) -> Result<bool, CliError> {
        let Some(at) = self.place(slug) else {
            return Ok(false);
        };
        let had = self.has(slug)?;
        self.digests.delete(slug).map_err(|_| unread())?;
        if at.is_dir() {
            fs::remove_dir_all(&at).map_err(|error| {
                CliError::new(
                    "unwritable_file",
                    format!("{} could not be deleted: {error}.", show(&at)),
                    "Delete it yourself. penv no longer uses it.",
                )
            })?;
        }
        Ok(had)
    }

    /// Whether anything is here under this name, changed or not.
    pub fn has(&self, slug: &str) -> Result<bool, CliError> {
        let Some(at) = self.place(slug) else {
            return Ok(false);
        };
        Ok(at.is_dir() || self.digests.get(slug).map_err(|_| unread())?.is_some())
    }
}

fn starts_nothing(folder: &Folder) -> bool {
    let text = folder.file("provider.toml").unwrap_or_default();
    Spec::parse(&folder.slug, text).is_ok_and(|spec| spec.starts().is_none())
}

/// The sha256 of every file's path and text. Lengths keep one file's end from
/// reading as another's start.
pub fn digest(folder: &Folder) -> String {
    let mut files: Vec<_> = folder.files.iter().collect();
    files.sort();
    let mut hash = Sha256::new();
    for text in files.iter().flat_map(|(path, text)| [path, text]) {
        hash.update((text.len() as u64).to_be_bytes());
        hash.update(text);
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// A folder from disk, without its hidden files.
pub fn read(root: &Path) -> Result<Folder, CliError> {
    let root = root.canonicalize().map_err(|error| disk(root, &error))?;
    let slug = root.file_name().map(|name| name.to_string_lossy().into());
    let mut files = Vec::new();
    let mut left = MOST;
    walk(&root, "", &mut files, &mut left)?;
    files.sort();
    Ok(Folder {
        slug: slug.unwrap_or_default(),
        files,
    })
}

fn walk(
    dir: &Path,
    prefix: &str,
    files: &mut Vec<(String, String)>,
    left: &mut usize,
) -> Result<(), CliError> {
    for entry in fs::read_dir(dir).map_err(|error| disk(dir, &error))? {
        let entry = entry.map_err(|error| disk(dir, &error))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let kind = entry.file_type().map_err(|error| disk(&path, &error))?;
        if kind.is_dir() {
            walk(&path, &format!("{prefix}{name}/"), files, left)?;
            continue;
        }
        if !kind.is_file() {
            return Err(CliError::new(
                "symlink",
                format!("{} is a link or no plain file.", show(&path)),
                "Copy the file into the folder.",
            ));
        }
        let size = entry.metadata().map_err(|error| disk(&path, &error))?.len();
        let rest = usize::try_from(size).ok();
        let rest = rest.and_then(|size| left.checked_sub(size));
        *left = rest.ok_or_else(|| {
            CliError::new(
                "too_large",
                format!("{} holds more than a provider does.", show(dir)),
                "Name the folder that holds provider.toml and cases/.",
            )
        })?;
        let text = fs::read_to_string(&path).map_err(|error| disk(&path, &error))?;
        files.push((format!("{prefix}{name}"), text));
    }
    Ok(())
}

fn disk(path: &Path, error: &std::io::Error) -> CliError {
    CliError::new(
        "io",
        format!("{}: {error}", show(path)),
        "Check the path and its permissions.",
    )
}

fn refused(code: &'static str, message: String, fix: &str) -> CliError {
    CliError::new(code, message, fix).with_exit(Exit::Validation)
}

fn unread() -> CliError {
    refused(
        "keychain",
        "penv could not read the system's keychain, where the digests of added providers are kept. Nothing was sent."
            .into(),
        "Unlock the system's password store, then run this again.",
    )
}

fn no_keychain() -> CliError {
    refused(
        "no_keychain",
        "penv keeps the digest of an added provider in the system's keychain, and there is none here to write to. Nothing was added."
            .into(),
        "Run it on a machine with a keychain that is unlocked. A CI job can use only the providers penv ships.",
    )
}
