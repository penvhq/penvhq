//! What picks the place a command goes to, for a person to check first.

use penv_cloud::Address;

use super::Interpreter;
use crate::provider::Fault;

pub struct Target {
    /// Without `https://`. Empty for a program.
    pub host: String,
    /// The variables that name the host. None: the vendor has one address.
    pub host_from: Vec<String>,
    /// The other settings in use. No credential is one.
    pub settings: Vec<Setting>,
}

pub struct Setting {
    pub name: String,
    pub value: String,
    pub env: String,
    /// The variable is not set, and this is the definition's own value.
    pub default: bool,
}

impl Interpreter {
    /// Asks nothing. Fails like a read whose variables are not set.
    pub fn target(&self, at: &Address) -> Result<Target, Fault> {
        let base = || {
            let given = self.given()?;
            Ok((self.base(&given)?, given))
        };
        let (base, given) = base().map_err(|stop| self.fault(stop, at))?;
        let url = self.spec.url.as_ref();
        let names_host = |name: &str| url.is_some_and(|url| url.uses(name));
        let vars = &self.spec.settings;
        let settings = vars
            .iter()
            .filter(|var| self.spec.url_setting() != Some(&var.name))
            .filter_map(|var| {
                Some(Setting {
                    name: var.name.clone(),
                    value: given.get(&var.name)?.clone(),
                    env: var.env.clone(),
                    default: self.is_default(&var.env),
                })
            });
        let from = vars.iter().filter(|var| names_host(&var.name));
        Ok(Target {
            host: base.trim_start_matches("https://").to_string(),
            host_from: from
                .filter(|var| !self.is_default(&var.env))
                .map(|var| var.env.clone())
                .collect(),
            settings: settings.collect(),
        })
    }

    fn is_default(&self, env: &str) -> bool {
        self.host.env.get(env).is_none_or(String::is_empty)
    }

    /// Whether penv has a way to change anything there.
    pub fn writes(&self) -> bool {
        let mut stores = self.spec.stores_of(self.name.as_deref());
        stores.any(|(_, store)| !store.writes.is_empty())
    }
}
