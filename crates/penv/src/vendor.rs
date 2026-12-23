//! One vendor of `penv-providers` as the binary uses it: the host it is given,
//! the names `.penv/config.toml` maps, and its failures as penv's own errors.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use penv_cloud::api::{Address, CloudKey};
use penv_cloud::error::printable;
use penv_cloud::vendor::Sender;
use penv_cloud::{Clock, SystemClock};
use penv_providers::{
    Ask, Chosen, Fault, Host, Interpreter, MAX_BODY, NoPrograms, Programs, Request, Response,
    TIMEOUT, Transport, Unreachable,
};

use crate::config::Config;
use crate::env::Env;
use crate::error::{CliError, Exit};
use crate::programs::Runner;

mod shown;
pub mod write;

pub struct Vendor {
    /// The word before the colon in `@penv=`.
    pub word: String,
    title: String,
    engine: Interpreter,
    /// The vendor's name for an environment, by penv's.
    environments: BTreeMap<String, String>,
    /// The vendor's name for a key, by penv's.
    keys: BTreeMap<String, String>,
}

/// What one environment holds.
pub struct Held {
    pub keys: Vec<CloudKey>,
    /// Names no variable can have, which nothing maps to one.
    pub skipped: Vec<String>,
    /// Names of things penv does not read there, for `check` alone to say.
    pub other_kind: Vec<String>,
}

impl Vendor {
    pub fn open(
        word: &str,
        chosen: Chosen,
        config: &Config,
        env: &Env,
    ) -> Result<Vendor, CliError> {
        let spec = &chosen.spec;
        let keys = config.provider_names(&spec.folder, "keys")?;
        check_keys(&spec.folder, &keys)?;
        // Only what the definition declares, and never what penv.cloud is shown.
        let given: BTreeMap<String, String> = spec
            .vars()
            .filter(|var| !var.env.starts_with("PENV_"))
            .filter_map(|var| Some((var.env.clone(), env.get(&var.env)?.to_string())))
            .collect();
        // The environment's own root wins over the committed file's.
        let from_env = spec
            .settings
            .iter()
            .filter(|var| spec.url_setting() == Some(&var.name))
            .any(|var| given.get(&var.env).is_some_and(|url| !url.is_empty()));
        let url = config.provider_url(&spec.folder).filter(|_| !from_env);
        let programs: Rc<dyn Programs> = match spec.starts() {
            Some(_) => Rc::new(Runner::here(&spec.title, env)),
            None => Rc::new(NoPrograms),
        };
        let host = Host {
            withheld: url.is_some(),
            url,
            env: Rc::new(given),
            transport: Rc::new(Wire(Sender::new(TIMEOUT, MAX_BODY))),
            programs,
        };
        Ok(Vendor {
            word: word.to_string(),
            title: printable(&spec.title),
            environments: config.provider_names(&spec.folder, "environments")?,
            engine: Interpreter::new(chosen.spec, chosen.name.as_deref(), host)
                .with_mapped(keys.values().cloned()),
            keys,
        })
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    /// The variables this vendor's credential is in.
    pub fn credential_vars(&self) -> impl Iterator<Item = &str> {
        let credentials = self.engine.spec().credentials.iter();
        credentials.map(|var| var.env.as_str())
    }

    /// The variables it needs that `env` does not set.
    pub fn missing(&self, env: &Env) -> Vec<&str> {
        let vars = self.engine.spec().vars();
        vars.filter(|var| !var.optional && var.default.is_none())
            .map(|var| var.env.as_str())
            .filter(|name| env.get(name).is_none_or(str::is_empty))
            .collect()
    }

    /// Asks the vendor. Nothing is kept: every command asks again.
    pub fn read(&self, at: &Address) -> Result<Held, CliError> {
        let environment = self.environments.get(&at.environment);
        let ask = Ask {
            at,
            environment: environment.unwrap_or(&at.environment),
            now: SystemClock.now(),
        };
        let shown = printable(&at.to_string());
        let spinner = crate::ui::spinner(&format!("Reading {shown}"));
        let found = self.engine.found(&ask, false);
        let found = found.map_err(|fault| self.refuse(fault))?;
        spinner.stop(&format!("Read {shown}"));
        let (keys, hidden) = renamed(found.keys(self.engine.spec()), &self.keys);
        if !hidden.is_empty() {
            crate::ui::warn(&format!(
                "{} also holds {} at {at}, which [providers.{}.keys] gives another name, so that one was left out.",
                self.title(),
                hidden.join(", "),
                self.engine.spec().folder
            ));
        }
        Ok(Held {
            keys,
            skipped: found.skipped(),
            other_kind: found.other_kind(),
        })
    }

    /// Say on stderr which names an environment has and a command does not get.
    pub fn report(&self, at: &Address, held: &Held) {
        let title = self.title();
        if !held.skipped.is_empty() {
            crate::ui::warn(&format!(
                "{title} holds {} at {at}, and a variable cannot have that name. Give it one under [providers.{}.keys] in .penv/config.toml.",
                held.skipped.join(", "),
                self.engine.spec().folder
            ));
        }
        let unset = held
            .keys
            .iter()
            .filter(|k| k.value.is_none() && !k.redacted);
        let unset: Vec<&str> = unset.map(|key| key.name.as_str()).collect();
        if !unset.is_empty() {
            let how = match self.engine.writes() {
                true => "Set one with penv set <KEY>".to_string(),
                false => format!("Set one in {title}"),
            };
            crate::ui::warn(&format!(
                "no stored value in {at}: {}. {how}.",
                unset.join(", ")
            ));
        }
    }

    /// The refusal of a command penv.cloud alone answers.
    pub fn unsupported(&self, command: &str) -> CliError {
        let title = self.title();
        let vars: Vec<&str> = self.credential_vars().collect();
        let vars = vars.join(", ");
        let does = match self.engine.writes() {
            true => {
                format!("penv reads from {title} and writes to it with penv set, unset and push")
            }
            false => format!("penv only reads from {title}"),
        };
        CliError::new(
            "unsupported",
            format!("{command} works only with penv.cloud, and the provider here is {title}."),
            format!(
                "{does}, with the credential in {vars}; do the rest in {title} itself. To use penv.cloud, add --provider penv."
            ),
        )
    }

    fn refuse(&self, fault: Fault) -> CliError {
        let title = self.title();
        let exit = match fault.kind.exit() {
            2 => Exit::Auth,
            3 => Exit::Validation,
            5 => Exit::NoCredential,
            6 => Exit::EnvironmentRefused,
            _ => Exit::Error,
        };
        let Some(words) = fault.words else {
            let code = fault.kind.word();
            let message = format!("{title} could not be read ({code}).");
            return CliError::new(code, message, "Try again.").with_exit(exit);
        };
        let fix = match words.code {
            "credential_withheld" => self.trusted_root(),
            // The engine is not told why: a certificate penv refuses ends here too.
            "offline" => "Check its address and the network. If its certificate is from your own authority, name that authority's bundle in SSL_CERT_FILE.".to_string(),
            _ => words.fix,
        };
        CliError::new(words.code, words.message, fix).with_exit(exit)
    }

    /// How a root only config.toml names comes to be trusted, if it can.
    fn trusted_root(&self) -> String {
        let spec = self.engine.spec();
        let settings = spec.settings.iter();
        let mut root = settings.filter(|var| spec.url_setting() == Some(&var.name));
        match root.next() {
            Some(var) => format!(
                "If you trust the url in .penv/config.toml, set {} to it in your own environment.",
                var.env
            ),
            None => format!(
                "Remove url from [providers.{}] in .penv/config.toml, and penv uses {}'s own address.",
                spec.folder, self.title
            ),
        }
    }
}

/// Each key under the name the config gives it, and the names left out because
/// the config gives that name to another key.
fn renamed(keys: Vec<CloudKey>, names: &BTreeMap<String, String>) -> (Vec<CloudKey>, Vec<String>) {
    let ours: BTreeMap<&str, &str> = names
        .iter()
        .map(|(ours, theirs)| (theirs.as_str(), ours.as_str()))
        .collect();
    let mut kept = Vec::new();
    let mut hidden = Vec::new();
    for mut key in keys {
        match ours.get(key.name.as_str()) {
            Some(name) => key.name = name.to_string(),
            None if names.contains_key(&key.name) => {
                hidden.push(key.name);
                continue;
            }
            None => {}
        }
        kept.push(key);
    }
    (kept, hidden)
}

fn check_keys(folder: &str, names: &BTreeMap<String, String>) -> Result<(), CliError> {
    let refuse = |message: String, fix: &str| {
        CliError::new("invalid_config", message, fix).with_exit(Exit::Validation)
    };
    let mut seen = BTreeSet::new();
    for (ours, theirs) in names {
        if !penv_schema::is_valid_key_name(ours) {
            return Err(refuse(
                format!("[providers.{folder}.keys] names {ours}, which is not a variable name."),
                "Put the variable's name on the left, such as DATABASE_URL = \"db-url\".",
            ));
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
        if theirs.is_empty() || theirs.contains("..") || !theirs.chars().all(plain) {
            return Err(refuse(
                format!("[providers.{folder}.keys] gives {ours} a name penv does not send."),
                "Use only letters, digits, '.', '_' and '-' in it.",
            ));
        }
        if !seen.insert(theirs) {
            return Err(refuse(
                format!("[providers.{folder}.keys] gives two variables the name {theirs}."),
                "Keep one of them.",
            ));
        }
    }
    Ok(())
}

/// The engine's requests over penv's own client.
struct Wire(Sender);

impl Transport for Wire {
    fn send(&self, request: &Request) -> Result<Response, Unreachable> {
        let (url, body) = (&request.url, request.body.as_deref());
        let sent = self.0.send(request.method, url, &request.headers, body);
        let answer = sent.map_err(|_| Unreachable)?;
        Ok(Response {
            status: answer.status,
            headers: answer.headers,
            body: answer.body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> CloudKey {
        CloudKey {
            name: name.to_string(),
            value: Some(format!("{name}_FAKE")),
            ..CloudKey::default()
        }
    }

    fn names(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        let pairs = pairs.iter();
        pairs.map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn a_mapped_name_wins_over_a_key_that_has_it_already() {
        let held = vec![key("db-url"), key("DATABASE_URL"), key("PORT")];
        let (kept, hidden) = renamed(held, &names(&[("DATABASE_URL", "db-url")]));
        let kept: Vec<_> = kept
            .into_iter()
            .map(|k| (k.name, k.value.unwrap()))
            .collect();
        assert_eq!(
            kept,
            [
                ("DATABASE_URL".to_string(), "db-url_FAKE".to_string()),
                ("PORT".to_string(), "PORT_FAKE".to_string()),
            ]
        );
        assert_eq!(hidden, ["DATABASE_URL"]);

        // Two that swap names swap.
        let swap = names(&[("A", "B"), ("B", "A")]);
        let (kept, hidden) = renamed(vec![key("A"), key("B")], &swap);
        assert_eq!(kept[0].name, "B");
        assert_eq!(kept[1].name, "A");
        assert!(hidden.is_empty());
    }

    #[test]
    fn a_key_map_penv_cannot_follow_is_refused() {
        for bad in [
            &[("db-url", "x")][..],
            &[("A", "a/b")],
            &[("A", "")],
            &[("A", "..")],
            &[("A", "x"), ("B", "x")],
        ] {
            let refused = check_keys("acme", &names(bad)).unwrap_err();
            assert_eq!(
                (refused.code, refused.exit),
                ("invalid_config", Exit::Validation)
            );
        }
        assert!(check_keys("acme", &names(&[("DATABASE_URL", "db-url")])).is_ok());
    }
}
