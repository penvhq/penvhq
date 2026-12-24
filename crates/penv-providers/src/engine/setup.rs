use std::cell::RefCell;
use std::rc::Rc;

use serde_json::Value;

use super::{Fallible, Interpreter, Names, Stop};
use crate::address::{Given, Parts};
use crate::provider::Kind;
use crate::spec::{Step, Var, is_label, plain_url};

/// What every request of one command shares.
pub struct Session<'a> {
    pub of: &'a Interpreter,
    /// The scheme, host and path every Request is added to.
    pub base: String,
    /// The environment's values. Credentials are here and in no [`Names`].
    pub given: Given,
    /// The address and the settings.
    pub names: Names,
    pub now: u64,
    /// Answers by request, so stores that ask the same thing ask once.
    pub asked: RefCell<Vec<(String, Rc<Vec<Value>>)>>,
}

impl<'a> Session<'a> {
    pub(super) fn new(
        of: &'a Interpreter,
        parts: Parts,
        given: Given,
        now: u64,
    ) -> Fallible<Session<'a>> {
        let mut names = parts.names();
        for setting in &of.spec.settings {
            if let Some(value) = given.get(&setting.name) {
                names.insert(setting.name.clone(), value.clone().into());
            }
        }
        Ok(Session {
            of,
            base: of.base(&given)?,
            given,
            names,
            now,
            asked: RefCell::default(),
        })
    }

    /// The file's headers, each replaced by the step's own of that name. One
    /// whose optional value is not set is left out.
    pub(super) fn headers(&self, step: &Step, names: &Names) -> Fallible<Vec<(String, String)>> {
        let own = |name: &str| {
            let mut own = step.headers.iter();
            own.any(|(other, _)| other.eq_ignore_ascii_case(name))
        };
        let top = self.of.spec.headers.iter().filter(|(name, _)| !own(name));
        let mut out = Vec::new();
        for (name, template) in top.chain(&step.headers) {
            let value = super::fill::header(template, |name| {
                let given = self.given.get(name).cloned();
                given.or_else(|| super::fill::plain(names.get(name)?))
            });
            let Some(value) = value else { continue };
            if value.chars().any(char::is_control) {
                return Err(Stop::new(Kind::Invalid, format!("Headers.{name}")).because(
                    format!("The {name} header has a line break or control character in it."),
                    "Remove it from the definition.",
                ));
            }
            out.push((name.clone(), value));
        }
        Ok(out)
    }
}

impl Interpreter {
    fn env<'a>(&'a self, var: &'a Var) -> Option<&'a str> {
        let set = self.host.env.get(&var.env).filter(|v| !v.is_empty());
        set.or(var.default.as_ref()).map(String::as_str)
    }

    /// Every value the environment gives, by placeholder name.
    pub(super) fn given(&self) -> Fallible<Given> {
        let missing = |vars: &[Var]| -> Vec<String> {
            vars.iter()
                .filter(|var| !var.optional && self.env(var).is_none())
                .map(|var| var.env.clone())
                .collect()
        };
        let name = &self.spec.title;
        if self.host.withheld {
            return Err(Stop::new(Kind::NoCredential, "Credential").because(
                format!("Only a file in the repository names this address for {name}, so penv sends it no credential."),
                "Ask the user to set the address in their own environment if they trust it.",
            ));
        }
        let lost = missing(&self.spec.credentials);
        if !lost.is_empty() {
            let lost = lost.join(" and ");
            return Err(Stop::new(Kind::NoCredential, "Credential").because(
                format!("{name} needs {lost}, and it is not set."),
                format!("Ask the user to set {lost} in the shell that starts you."),
            ));
        }
        let mut lost = missing(&self.spec.settings);
        if self.host.url.is_some() {
            let vars = &self.spec.settings;
            let in_url = |name: &str| self.spec.url.as_ref().is_some_and(|url| url.uses(name));
            lost.retain(|env| {
                !vars.iter().any(|v| {
                    let signed = self.spec.sign.is_some() && v.name == "region";
                    v.env == *env && in_url(&v.name) && !signed
                })
            });
        }
        if !lost.is_empty() {
            let lost = lost.join(" and ");
            return Err(Stop::new(Kind::Invalid, "Setting").because(
                format!("{name} needs {lost}, and it is not set."),
                format!("Set {lost}."),
            ));
        }
        let mut given = Given::new();
        for var in self.spec.vars() {
            let Some(value) = self.env(var) else { continue };
            if value.chars().any(char::is_control) {
                return Err(Stop::new(Kind::Invalid, "Setting").because(
                    format!("{} has a line break or control character in it.", var.env),
                    format!("Set {} again without the trailing newline.", var.env),
                ));
            }
            given.insert(var.name.clone(), value.to_string());
        }
        // The signature names the region, whatever host the request goes to.
        if self.spec.sign.is_some() && !given.get("region").is_some_and(|r| is_label(r)) {
            return Err(Stop::new(Kind::Invalid, "Setting").because(
                "The region setting is not the name of a region.",
                "Set it to a name such as us-east-1.",
            ));
        }
        Ok(given)
    }

    pub(super) fn base(&self, given: &Given) -> Fallible<String> {
        let bad = |message: String| {
            Stop::new(Kind::Invalid, "Url").because(
                message,
                "Use an https address with a host and nothing after its path.",
            )
        };
        let Some(template) = &self.spec.url else {
            return Ok(String::new());
        };
        let whole = self.spec.url_setting().is_some();
        let url = match &self.host.url {
            Some(url) => url.clone(),
            None => template.render(str::to_string, |name| {
                let value = given.get(name).cloned().unwrap_or_default();
                if whole || is_label(&value) {
                    Ok(value)
                } else {
                    Err(bad(format!(
                        "The {name} setting is not one part of a host name."
                    )))
                }
            })?,
        };
        plain_url(&url).ok_or_else(|| {
            bad(format!(
                "The address of {} is not a plain https URL, and a credential only travels over https.",
                self.spec.title
            ))
        })
    }
}
