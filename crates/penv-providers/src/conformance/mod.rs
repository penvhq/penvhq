//! Replays a folder's cases against the engine, in memory. No network, no
//! environment, no clock, and no planted value in what it returns.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher, RandomState};

use serde::Serialize;

use crate::case::Case;
use crate::diagnostic::{Diagnostic, Position};
use crate::folder::{Folder, bad_name};
use crate::spec::{self, NextPage, Read, Spec};

mod canaries;
mod read;
pub(crate) mod write;

use read::Runner;

const NOW: u64 = 1_440_938_160;
const EXPECT_READ: &str = "values";

/// The cases every folder has, and the outcomes each may expect. Vendors such as
/// Vault answer 403 for a bad token, so `auth_refused` may be `denied`.
const REQUIRED: [(&str, &[&str]); 4] = [
    ("read", &[EXPECT_READ]),
    ("auth_refused", &["auth", "denied"]),
    ("env_refused", &["denied", "not_found"]),
    ("unknown_address", &["not_found", "denied"]),
];

/// The same for a Read that starts a program: exit codes seldom tell a bad
/// credential from an unknown address.
const STARTED: [(&str, &[&str]); 2] = [
    ("read", &[EXPECT_READ]),
    (
        "refused",
        &["program_failed", "auth", "denied", "not_found"],
    ),
];
/// Required when NameMatch can find nothing in a good answer.
const UNKNOWN: (&str, &[&str]) = ("unknown_address", &["not_found"]);

/// Required when a Read has pages, or uses `FailIfFound`.
const PAGED: (&str, &[&str]) = ("paged", &[EXPECT_READ]);
const PARTIAL: (&str, &[&str]) = (
    "partial",
    &[
        "auth",
        "denied",
        "not_found",
        "rate_limited",
        "unavailable",
        "invalid_response",
    ],
);

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub provider: String,
    pub ok: bool,
    /// The files under `cases/`.
    pub cases: Count,
    /// The rules every provider is held to, with no file of their own.
    pub checks: Count,
    pub diagnostics: Vec<Diagnostic>,
    pub missing: Vec<String>,
    /// How each list pages: by `token`, `url` or `numbered`, or `none`.
    pub paging: BTreeMap<String, &'static str>,
    /// Cases with no vendor page behind them.
    pub assumed: Vec<String>,
    /// Always false: a replay proves the folder matches the documentation only.
    pub live: bool,
    pub next: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Count {
    pub passed: usize,
    pub failed: usize,
}

/// Every case and built-in check, with values minted for this run.
pub fn run(folder: &Folder) -> Report {
    run_with(folder, RandomState::new().build_hasher().finish())
}

/// The same report for the same folder, whatever the seed.
pub fn run_with(folder: &Folder, seed: u64) -> Report {
    let mut found = Vec::new();
    let mut cases = BTreeMap::new();
    let mut broken = Vec::new();
    for (path, text) in &folder.files {
        let name = path
            .strip_prefix("cases/")
            .and_then(|name| name.strip_suffix(".toml"))
            .filter(|name| !name.contains('/'));
        match name {
            Some(name) => match Case::parse(path, text) {
                Ok(case) => {
                    cases.insert(name.to_string(), case);
                }
                Err(errors) => {
                    found.extend(errors.into_iter().map(|d| d.case(name)));
                    broken.push(name.to_string());
                }
            },
            None if path == spec::FILE => {}
            None => found.push(Diagnostic::new(
                path,
                Position::START,
                "unexpected_file",
                "A provider is provider.toml and cases/*.toml. penv runs nothing else.",
                "Remove this file.",
            )),
        }
    }

    let spec = match folder.file(spec::FILE) {
        Some(text) => Spec::parse(&folder.slug, text),
        None => Err(vec![Diagnostic::new(
            spec::FILE,
            Position::START,
            "field_missing",
            "provider.toml is missing.",
            "Write it beside cases/.",
        )]),
    };
    let mut counts = [Count::default(), Count::default()];
    counts[0].failed = broken.len();
    let mut required: Vec<String> = Vec::new();
    let mut paging = BTreeMap::new();
    if let Some(why) = bad_name(&folder.slug) {
        found.push(Diagnostic::new(
            spec::FILE,
            Position::START,
            "field_invalid",
            why,
            "Rename the folder.",
        ));
    }
    match spec {
        Err(errors) => {
            // The definition comes first: no case means anything until it loads.
            required.extend(REQUIRED.iter().map(|(name, _)| name.to_string()));
            found.splice(0..0, errors);
        }
        Ok(spec) => {
            required = names_required(&spec);
            let reads = spec.stores.iter().flat_map(|store| &store.reads);
            for Read { step, .. } in reads {
                paging.extend(
                    step.next
                        .as_ref()
                        .map(|next| (step.field.clone(), next.word())),
                );
            }
            let runner = Runner::new(&spec, &cases, seed);
            // The plain read explains most other failures.
            let mut order: Vec<_> = cases.iter().collect();
            order.sort_by_key(|(name, _)| !name.ends_with("read"));
            let results = order
                .into_iter()
                .map(|(name, case)| (0, one(&runner, &spec, name, case)));
            let checks = runner.built_in().into_iter().map(|check| (1, check));
            for (which, result) in results.chain(checks) {
                if result.is_empty() {
                    counts[which].passed += 1;
                } else {
                    counts[which].failed += 1;
                }
                for diagnostic in result {
                    let same = |d: &Diagnostic| {
                        (&d.file, d.at, d.code, &d.message)
                            == (
                                &diagnostic.file,
                                diagnostic.at,
                                diagnostic.code,
                                &diagnostic.message,
                            )
                    };
                    if !found.iter().any(same) {
                        found.push(diagnostic);
                    }
                }
            }
            // A case that is wrong or missing is the likely reason, and comes first.
            let lacks = |name: &String| !cases.contains_key(name);
            if found.is_empty() && !required.iter().any(lacks) {
                found = runner.unused();
            }
        }
    }

    let missing: Vec<String> = required
        .into_iter()
        .filter(|name| !cases.contains_key(name) && !broken.contains(name))
        .collect();
    let next = match (found.first(), missing.first()) {
        (Some(first), _) => format!(
            "Fix {}:{}, then run the test again.",
            first.file, first.at.line
        ),
        (None, Some(name)) => format!("Write cases/{name}.toml, then run the test again."),
        (None, None) => {
            "Run the four commands in AGENTS.md. No real account has been read: report live as false."
                .into()
        }
    };
    Report {
        provider: folder.slug.clone(),
        ok: found.is_empty() && missing.is_empty(),
        cases: counts[0],
        checks: counts[1],
        diagnostics: found,
        missing,
        paging,
        assumed: cases
            .iter()
            .filter(|(_, case)| case.source.is_none())
            .map(|(name, _)| name.clone())
            .collect(),
        live: false,
        next,
    }
}

/// The cases a file needs: `read`, or `workers_read` for each product with a Name.
fn names_required(spec: &Spec) -> Vec<String> {
    let mut out = Vec::new();
    for name in spec.names() {
        let stores = spec.stores_of(name);
        let steps: Vec<_> = stores.flat_map(|(_, store)| &store.reads).collect();
        let started = spec.starts().is_some();
        let always: &[_] = if started { &STARTED } else { &REQUIRED };
        let mut names: Vec<_> = always.iter().map(|(name, _)| *name).collect();
        if started && steps.iter().any(|read| read.name_match.is_some()) {
            names.push(UNKNOWN.0);
        }
        if steps.iter().any(|read| paged(&read.step.next)) {
            names.push(PAGED.0);
        }
        if steps.iter().any(|read| !read.step.fail_if_found.is_empty()) {
            names.push(PARTIAL.0);
        }
        names.extend(write::required(spec, name));
        let prefix = name.map(|name| format!("{name}_")).unwrap_or_default();
        out.extend(names.into_iter().map(|name| format!("{prefix}{name}")));
    }
    out
}

fn paged(next: &Option<NextPage>) -> bool {
    !matches!(next, None | Some(NextPage::None))
}

/// One case, once it says which product it speaks to.
fn one(runner: &Runner, spec: &Spec, name: &str, case: &Case) -> Vec<Diagnostic> {
    let product = case.name.as_deref();
    if !spec.names().contains(&product) {
        let names: Vec<_> = spec.names().into_iter().flatten().collect();
        let fix = if names.is_empty() {
            "Remove Name: no store of this file has one.".to_string()
        } else {
            format!(
                "Write Name, above every table: one of {}.",
                names.join(", ")
            )
        };
        let file = format!("cases/{name}.toml");
        let message = "The case does not say which stores it speaks to.";
        return vec![
            Diagnostic::new(&file, Position::START, "case_invalid", message, fix).case(name),
        ];
    }
    let prefix = product.map(|name| format!("{name}_")).unwrap_or_default();
    let role = name.strip_prefix(&prefix).unwrap_or(name);
    runner.case(name, role, case)
}

#[cfg(test)]
mod tests {
    use penv_cloud::EnvBody;

    use super::canaries::Canaries;
    use super::*;
    use crate::case::Planted;
    use crate::provider::{Fault, Kind};

    #[test]
    fn a_built_in_rule_that_does_not_hold_is_reported() {
        let folder = Folder::built_in("doppler").unwrap();
        let spec = Spec::parse("doppler", folder.file(spec::FILE).unwrap()).unwrap();
        let cases = BTreeMap::new();
        let runner = Runner::new(&spec, &cases, 7);
        let read = Ok(EnvBody::default());
        let found = runner.verdict("withheld", read, 1, Some(Kind::NoCredential), 0);
        assert_eq!(found[0].code, "rule_broken");
        assert_eq!(found[0].case.as_deref(), Some("built-in withheld"));
        let token = runner.canaries.of(&Planted::Fake("token".into()));
        let fault = Fault {
            kind: Kind::Auth,
            status: None,
            field: Some(token.to_string()),
            words: None,
        };
        let found = runner.verdict("leak", Err(fault), 1, None, 1);
        assert_eq!(found[0].code, "value_leaked");
        assert!(!format!("{found:?}").contains(Canaries::core(token)));
    }
}
