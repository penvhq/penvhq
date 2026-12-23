//! Which provider a command reads from, and at what address. `--provider` wins,
//! then the prefix of `@penv=` in the schema, then penv.cloud. The API root is
//! what the environment names (`PENV_URL` for penv.cloud, the vendor's own
//! variable otherwise), then `[providers.<folder>] url` in `.penv/config.toml`,
//! then the provider's default. Credentials from the environment never go to a
//! root that only `config.toml` names.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use penv_cloud::provider::{self, Provider};
use penv_providers::{Folder, Words};
use penv_schema::{Diagnostic, Schema};

use crate::added::Added;
use crate::env::Env;
use crate::error::CliError;
use crate::vendor::Vendor;

static FLAG: OnceLock<Option<String>> = OnceLock::new();
static CWD: OnceLock<PathBuf> = OnceLock::new();

/// Remember `--provider` and where the command runs, for the first cloud read.
pub fn remember(flag: Option<&str>, cwd: &Path) {
    let _ = FLAG.set(flag.map(str::to_string));
    let _ = CWD.set(cwd.to_path_buf());
}

/// `--provider`, as it was given.
pub fn flag() -> Option<String> {
    FLAG.get().cloned().flatten()
}

/// penv.cloud, at the root this command uses.
pub struct Chosen {
    pub provider: &'static Provider,
    pub url: String,
    /// The root came from `.penv/config.toml`. A committed file can be changed
    /// in a pull request, so credentials read from the environment (a token,
    /// CI OIDC, an AWS proof) are not sent there; only a login this machine
    /// holds for that root is.
    pub from_config: bool,
}

/// penv.cloud and the vendors share no client, credential or cache, so which
/// one it is comes before any of them.
pub enum Choice {
    Penv(Chosen),
    Vendor(Box<Vendor>),
}

pub fn choose(env: &Env) -> Result<Choice, CliError> {
    let found = CWD
        .get()
        .and_then(|cwd| crate::source::load(cwd).ok())
        .map(|(path, schema)| (path.parent().map(Path::to_path_buf), schema));
    let word = word(found.as_ref().map(|(_, schema)| schema));
    let load = || match found.as_ref().and_then(|(dir, _)| dir.as_deref()) {
        Some(dir) => crate::config::Config::load(dir),
        None => Ok(crate::config::Config::default()),
    };
    let Some(provider) = provider::find(&word) else {
        let chosen = find(&word)?;
        return Vendor::open(&word, chosen, &load()?, env)
            .map(|vendor| Choice::Vendor(Box::new(vendor)));
    };
    let from_env = env
        .get(penv_cloud::api::URL_VAR)
        .filter(|v| !v.is_empty() && provider.slug == provider::DEFAULT)
        .map(str::to_string);
    let from_config = load()?.provider_url(provider.slug);
    let (url, from_config) = match (from_env, from_config) {
        (Some(url), _) => (url, false),
        (None, Some(url)) => (url, true),
        (None, None) => (provider.default_url.to_string(), false),
    };
    Ok(Choice::Penv(Chosen {
        provider,
        url,
        from_config,
    }))
}

/// Refuses a command only penv.cloud answers, before it reads or asks anything.
/// What else is wrong with the choice is for the command to say.
pub fn penv_only(env: &Env, command: &str) -> Result<(), CliError> {
    match choose(env) {
        Ok(Choice::Vendor(vendor)) => Err(vendor.unsupported(command)),
        _ => Ok(()),
    }
}

/// The word that names the provider: the flag, the header, then penv.cloud's.
fn word(schema: Option<&Schema>) -> String {
    flag()
        .or_else(|| schema?.provider.clone())
        .unwrap_or_else(|| provider::DEFAULT.to_string())
}

/// What a person calls the vendor this schema is read from. `None`: penv.cloud.
pub fn vendor_title(schema: &Schema) -> Option<String> {
    let word = word(Some(schema));
    if provider::find(&word).is_some() {
        return None;
    }
    Some(find(&word).map_or(word, |chosen| chosen.spec.title))
}

/// The variables that hold the credential of the vendor this command chose. A
/// schema with no `@penv=` can still read one, by `--provider` and `penv()`.
/// Empty: penv.cloud.
pub fn credential_vars(schema: &Schema) -> Vec<String> {
    let word = word(Some(schema));
    if provider::find(&word).is_some() {
        return Vec::new();
    }
    let credentials = find(&word).map(|chosen| chosen.spec.credentials);
    let vars = credentials.into_iter().flatten();
    vars.map(|var| var.env).collect()
}

/// A vendor by its word: one penv ships, then one a person added on this
/// machine. A definition in a repository is never looked at.
pub fn find(word: &str) -> Result<penv_providers::Chosen, CliError> {
    find_with(word, Added::here)
}

pub fn find_with(
    word: &str,
    added: impl FnOnce() -> Added,
) -> Result<penv_providers::Chosen, CliError> {
    let refuse = |words: Words| CliError::new(words.code, words.message, words.fix);
    penv_providers::find_in(&[folder(word, added)?], word).map_err(refuse)
}

/// The definition a word names, whichever of its products.
pub fn folder(word: &str, added: impl FnOnce() -> Added) -> Result<Folder, CliError> {
    let slug = word.split('.').next().unwrap_or_default();
    if let Some(folder) = Folder::built_in(slug) {
        return Ok(folder);
    }
    let added = added();
    if let Some(folder) = added.folder(slug)? {
        return Ok(folder);
    }
    let mut all: Vec<String> = provider::slugs().iter().map(|s| s.to_string()).collect();
    for built_in in penv_providers::BUILT_IN {
        let folder = built_in.folder();
        let text = folder.file("provider.toml").unwrap_or_default();
        if let Ok(spec) = penv_providers::Spec::parse(&folder.slug, text) {
            all.extend(spec.names().into_iter().map(|name| spec.provider(name)));
        }
    }
    all.extend(added.slugs());
    Err(CliError::new(
        "unknown_provider",
        format!(
            "penv has no provider named {}. It has: {}.",
            penv_cloud::error::printable(word),
            all.join(", ")
        ),
        "Name one of those in @penv= or --provider. A person adds a private one with `penv provider add <folder>`.",
    ))
}

/// `@penv=cloudflare.workers/api` reads as an org on penv.cloud. Said only where
/// the word before the dot is a vendor's, since an org's name may have a dot.
pub fn missing_colon(schema: &Schema, source: &str) -> Option<Diagnostic> {
    if schema.provider.is_some() {
        return None;
    }
    let (org, project) = schema.address()?;
    let meant = penv_providers::missing_colon(&format!("{org}/{project}"))?;
    let folder = meant.split('.').next().unwrap_or_default();
    Folder::built_in(folder)?;
    let written = format!("@penv={org}/{project}");
    let mut lines = source.split('\n').zip(1u32..);
    let (line, column) = lines.find_map(|(text, line)| Some((line, text.find(&written)?)))?;
    Some(Diagnostic::new(
        line,
        column as u32 + 1,
        "missing_colon",
        format!("@penv={org}/{project} is the org {org} on penv.cloud; did you mean {meant}?"),
    ))
}
