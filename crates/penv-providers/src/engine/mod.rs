//! Runs one `provider.toml` over the injected host.
//!
//! `setup` turns the environment into a [`Session`], `send` makes one request
//! and follows a list's pages, `read` finds the variables. `plan` decides what
//! a write does to each, `write` and `document` do it.

use std::collections::{BTreeMap, BTreeSet};

use penv_cloud::error::printable;
use penv_cloud::{Address, EnvBody, Fetched};
use serde_json::{Value, json};

use crate::address;
use crate::provider::{Ask, Fault, Host, Kind, Words};
use crate::spec::Spec;

mod document;
mod fill;
mod found;
mod parse;
mod plan;
mod program;
mod read;
mod seal;
mod send;
mod setup;
mod target;
mod write;

pub use found::{Entry, Found, Held, Standing, StoreFound};
pub(crate) use plan::REFUSALS;
pub use plan::{Action, Change, Note, Plan, Planned};
pub(crate) use send::CONTENT_TYPE;
use setup::Session;
pub use target::{Setting, Target};
pub(crate) use write::Rehearsal;
pub use write::{Done, Outcome, Report};

/// What placeholders stand for. Credentials are never among them.
pub type Names = BTreeMap<String, Value>;

/// Runs the stores of one `@penv=` word.
pub struct Interpreter {
    spec: Spec,
    name: Option<String>,
    host: Host,
    /// Fixed only where a case compares requests. Else each attempt has its own.
    request_id: Option<String>,
    /// Names that are no variable's, which the config maps to one.
    mapped: BTreeSet<String>,
}

/// A failure before it has words.
struct Stop {
    kind: Kind,
    status: Option<u16>,
    field: String,
    /// Our own sentence, for the kinds whose cause is not the kind itself.
    detail: Option<(String, String)>,
    /// The code of a program that did not start, in place of the kind's own.
    code: Option<&'static str>,
}

type Fallible<T> = Result<T, Stop>;

impl Stop {
    fn new(kind: Kind, field: impl Into<String>) -> Stop {
        Stop {
            kind,
            status: None,
            field: field.into(),
            detail: None,
            code: None,
        }
    }

    fn because(mut self, message: impl Into<String>, fix: impl Into<String>) -> Stop {
        self.detail = Some((message.into(), fix.into()));
        self
    }

    fn status(mut self, status: u16) -> Stop {
        self.status = Some(status);
        self
    }

    /// The vendor's answer does not have the shape the definition gives it.
    fn shape(field: impl Into<String>, message: impl Into<String>) -> Stop {
        Stop::new(Kind::InvalidResponse, field).because(
            message,
            "Compare provider.toml with the vendor's documented response.",
        )
    }
}

impl Interpreter {
    /// `name` is the `Name` of the stores to use, `None` for those without one.
    pub fn new(spec: Spec, name: Option<&str>, host: Host) -> Interpreter {
        Interpreter {
            spec,
            name: name.map(str::to_string),
            host,
            request_id: None,
            mapped: BTreeSet::new(),
        }
    }

    pub(crate) fn with_request_id(mut self, id: &str) -> Interpreter {
        self.request_id = Some(id.to_string());
        self
    }

    /// Reads these names as they are, though no variable can have them: the
    /// caller maps each to a variable.
    pub fn with_mapped(mut self, names: impl IntoIterator<Item = String>) -> Interpreter {
        self.mapped.extend(names);
        self
    }

    fn takes(&self, name: &str) -> bool {
        read::is_identifier(name) || self.mapped.contains(name)
    }

    pub fn spec(&self) -> &Spec {
        &self.spec
    }

    /// Every key of one environment. A withheld one has `redacted` and no value.
    pub fn read(&self, ask: &Ask) -> Result<Fetched, Fault> {
        let found = self.found(ask, false)?;
        Ok(Fetched::Body {
            etag: None,
            body: EnvBody {
                keys: found.keys(&self.spec),
                skipped: found.skipped(),
                ..EnvBody::default()
            },
        })
    }

    /// What is there now, store by store. While pushing, a list that is there
    /// and empty is an empty store.
    pub fn found(&self, ask: &Ask, pushing: bool) -> Result<Found, Fault> {
        let found = self
            .session(ask)
            .and_then(|session| session.find(pushing).map(|stores| Found { stores }));
        found.map_err(|stop| self.fault(stop, ask.at))
    }

    /// The proof a cache would be sealed against, found without the network. It
    /// holds the credential, so it is never shown.
    pub fn identity(&self, at: &Address) -> Result<String, Fault> {
        let proof = || {
            let given = self.given()?;
            let url = self.base(&given)?;
            let values = self.spec.vars();
            let values: Vec<_> = values.map(|v| (&v.name, given.get(&v.name))).collect();
            let provider = self.spec.provider(self.name.as_deref());
            Ok(json!([provider, self.spec.digest, url, values]).to_string())
        };
        proof().map_err(|stop| self.fault(stop, at))
    }

    /// The stores this interpreter speaks for, checked against the address.
    /// Nothing is sent before this.
    fn session(&self, ask: &Ask) -> Fallible<Session<'_>> {
        let name = self.name.as_deref();
        let word = self.spec.provider(name);
        let invalid =
            |(message, fix): (String, String)| Stop::new(Kind::Invalid, "").because(message, fix);
        if self.spec.stores_of(name).next().is_none() {
            return Err(invalid((
                format!("{} has no store named {word}.", self.spec.title),
                "Check the word before the colon in @penv=.".into(),
            )));
        }
        let parts = address::Parts {
            org: &ask.at.org,
            project: &ask.at.project,
            environment: ask.environment,
        };
        parts.check(&self.spec, name).map_err(invalid)?;
        let given = self.given()?;
        let clash = parts.clash(&self.spec, name, &given, &self.mapped);
        clash.map_err(invalid)?;
        Session::new(self, parts, given, ask.now)
    }

    fn fault(&self, stop: Stop, at: &Address) -> Fault {
        self.fault_of(stop, at, "read")
    }

    /// `verb`: what the credential could not do there.
    fn fault_of(&self, stop: Stop, at: &Address, verb: &str) -> Fault {
        let name = &self.spec.title;
        let at = [&at.org, &at.project, &at.environment];
        let at: Vec<_> = at.into_iter().filter(|part| !part.is_empty()).collect();
        let at = at.iter().map(|part| part.as_str()).collect::<Vec<_>>();
        let at = printable(&at.join("/"));
        let status = stop.status.map(|s| format!(" ({s})")).unwrap_or_default();
        let required = self.spec.credentials.iter().filter(|var| !var.optional);
        let vars = required.map(|var| var.env.as_str()).collect::<Vec<_>>();
        let vars = vars.join(" and ");
        let (code, message, fix) = match stop.kind {
            Kind::NoCredential if self.host.withheld => {
                ("credential_withheld", String::new(), String::new())
            }
            Kind::NoCredential => ("no_credential", String::new(), String::new()),
            Kind::Offline => (
                "offline",
                format!("{name} could not be reached."),
                "Check the network, then try again.".to_string(),
            ),
            Kind::Auth => (
                "auth_refused",
                format!("{name} refused the credential in {vars}{status}."),
                format!("Ask the user for a credential that can {verb} {at}."),
            ),
            Kind::Denied => (
                "env_refused",
                format!("{name} refused to {verb} {at}{status}."),
                format!(
                    "Ask the user to check that the credential in {vars} is valid and can {verb} it."
                ),
            ),
            Kind::NotFound => (
                "unknown_address",
                format!("{name} has nothing at {at}, or hides it from this credential{status}."),
                "Check @penv= and --env, then what the credential can read.".to_string(),
            ),
            Kind::RateLimited => (
                "rate_limited",
                format!("{name} is limiting requests{status}."),
                "Wait a minute, then try again.".to_string(),
            ),
            Kind::Unavailable => (
                "unavailable",
                format!("{name} failed on its side{status}."),
                "Try again later.".to_string(),
            ),
            Kind::InvalidResponse => ("invalid_response", String::new(), String::new()),
            Kind::Conflict => ("conflict", String::new(), String::new()),
            Kind::ProgramFailed => ("program_failed", String::new(), String::new()),
            Kind::Invalid => ("invalid_provider_input", String::new(), String::new()),
        };
        let code = stop.code.unwrap_or(code);
        let (message, fix) = stop.detail.unwrap_or((message, fix));
        Fault {
            kind: stop.kind,
            status: stop.status,
            field: Some(stop.field),
            words: Some(Box::new(Words { code, message, fix })),
        }
    }
}
