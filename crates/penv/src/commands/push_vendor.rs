use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use penv_schema::functions::Policy;
use penv_schema::resolve::{Raw, penv_addresses, resolve_full, tainted};
use penv_schema::{Schema, Values};

use crate::env::Env;
use crate::error::{CliError, Exit};
use crate::output::{Output, Report};
use crate::source;
use crate::vendor::Vendor;
use crate::vendor::write::{Beside, Flags, Item, Order, Verb, Writer, environment_in, files};

/// Send the local values to a vendor. Nothing is deleted, there or here.
#[allow(clippy::too_many_arguments)]
pub fn run(
    out: &Output,
    cwd: &Path,
    vendor: &Vendor,
    env_flag: Option<&str>,
    org_flag: Option<&str>,
    prune: bool,
    flags: Flags,
    env: &Env,
) -> Result<Report, CliError> {
    let title = vendor.title();
    if prune {
        return Err(CliError::new(
            "unsupported",
            format!("--prune works only with penv.cloud. A push to {title} deletes nothing."),
            "Push without --prune, then delete a key with penv unset <KEY>.",
        ));
    }
    if org_flag.is_some_and(|org| !org.is_empty()) {
        return Err(CliError::new(
            "unsupported",
            format!("--org works only with penv.cloud, and the provider here is {title}."),
            "Push without --org: @penv= names the place.",
        ));
    }
    let (schema_path, schema) = super::load_schema(cwd)?;
    let dir = schema_path.parent().unwrap_or(cwd);
    // A push to production by its address reads production's files, not the
    // ones something else in this shell or repository names.
    let named = match (env_flag.filter(|v| !v.is_empty()), flags.to) {
        (None, Some(to)) => environment_in(to).map(str::to_string),
        _ => source::named_environment(env_flag, env, &schema, dir),
    };
    let environment = named.unwrap_or_else(|| source::DEFAULT_ENVIRONMENT.to_string());
    source::check_environment(&environment)?;
    let order = Order {
        verb: Verb::Push,
        key: None,
        environment: &environment,
        flags,
    };
    let writer = Writer::open(vendor, &order, &schema, out, env)?;
    let (items, beside) = local(&schema, dir, &environment, env)?;
    let done = writer.run(out, items, beside)?;
    Ok(Report::new(done.json.into(), done.lines.join("\n")))
}

/// What the shared files hold, computed. A default is the schema's, `random()`
/// is this machine's and `penv()` another place's, so none of them is sent.
fn local(
    schema: &Schema,
    dir: &Path,
    environment: &str,
    env: &Env,
) -> Result<(Vec<Item>, Beside), CliError> {
    let shared = penv_dotenv::shared(environment);
    let layers = source::layers(dir, &shared)?;
    let mut beside = Beside {
        from: files(&layers.read),
        left: Vec::new(),
    };
    let mut names = Vec::new();
    for (name, raw) in &layers.raw {
        if raw.text.is_empty() {
            continue;
        }
        match stays(name, raw) {
            Some(why) => beside.left.push((name.clone(), why)),
            None => names.push(name.clone()),
        }
    }
    let raw = source::with_defaults(schema, layers.raw);
    let read = resolve_full(
        &raw,
        env.as_map(),
        environment,
        &Values::new(),
        &Policy::default(),
    );
    let mut errors = read.errors;
    errors.retain(|error| names.contains(&error.key));
    source::warn_unset(&errors);
    if source::failed(&errors) {
        return Err(source::unresolved(&errors));
    }
    let mut from_here = read.outside;
    from_here.retain(|name, _| names.contains(name));
    if !from_here.is_empty() {
        return Err(only_here(&from_here));
    }
    let secret = |name: &str| schema.get(name).is_none_or(|key| key.sensitive);
    let from_secrets = tainted(&read.deps, secret);
    let items: Vec<Item> = names
        .into_iter()
        .filter_map(|name| {
            let value = read.values.get(&name).filter(|value| !value.is_empty())?;
            Some(Item {
                value: Some(value.clone()),
                sensitive: secret(&name) || from_secrets.contains(&name),
                name,
            })
        })
        .collect();
    if items.is_empty() {
        let wanted = shared.join(" or ");
        return Err(CliError::new(
            "nothing_to_push",
            match beside.from.is_empty() {
                true => {
                    format!("there is no {wanted} for {environment}, so there is nothing to push.")
                }
                false => format!("{} hold(s) no value to push.", beside.from.join(", ")),
            },
            format!("Write the values to {wanted} first, or run penv set <KEY> to push one key."),
        )
        .with_exit(Exit::Validation));
    }
    Ok((items, beside))
}

/// Refuses lines that would send what only this shell holds. No file that was
/// reviewed says what those values are.
fn only_here(keys: &BTreeMap<String, BTreeSet<String>>) -> CliError {
    let said = keys.iter().map(|(key, variables)| {
        let variables: Vec<&str> = variables.iter().map(String::as_str).collect();
        format!(
            "{key} is computed from {}, which only your environment sets.",
            variables.join(", ")
        )
    });
    let said: Vec<String> = said.collect();
    let sets = keys.keys().map(|key| format!("penv set {key}"));
    let sets: Vec<String> = sets.collect();
    CliError::new(
        "value_from_environment",
        format!("{} Nothing was sent.", said.join(" ")),
        format!(
            "Take the line out of the file and give the value with {}, or single-quote it if the $ is part of the value.",
            sets.join(" and ")
        ),
    )
    .with_exit(Exit::Validation)
}

/// Why a line is not sent.
fn stays(name: &str, raw: &Raw) -> Option<&'static str> {
    if !raw.computed {
        return None;
    }
    if raw.text.trim_start().starts_with("random(") {
        return Some("random() is this machine's own");
    }
    let one = BTreeMap::from([(name.to_string(), raw.clone())]);
    (!penv_addresses(&one).is_empty()).then_some("penv() reads it from another place")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_made_here_or_read_elsewhere_stays() {
        let why = |raw: Raw| stays("API_KEY", &raw);
        assert!(why(Raw::computed("random(length=32)")).is_some());
        assert!(why(Raw::computed("penv(production/API_KEY)")).is_some());
        assert!(why(Raw::computed("concat(a, $B)")).is_none());
        assert!(why(Raw::literal("random(length=32)")).is_none());
        assert!(why(Raw::literal("sk_test_FAKE")).is_none());
    }
}
