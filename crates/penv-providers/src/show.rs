use std::collections::BTreeMap;

use serde::Serialize;

use crate::spec::{ADDRESS, Spec, Var};

/// What an agent needs to use a provider. Presence only, never a value.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Shown {
    pub slug: String,
    pub name: String,
    pub capabilities: &'static [&'static str],
    pub live: bool,
    pub schema_line: String,
    /// Where each part of the address goes, or `unused`.
    pub address: BTreeMap<&'static str, String>,
    pub credentials: Vec<Needed>,
    pub settings: Vec<Needed>,
    pub ready: bool,
    pub next: String,
}

#[derive(Debug, Serialize)]
pub struct Needed {
    pub env: String,
    pub optional: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    pub present: bool,
}

pub fn show(spec: &Spec, present: impl Fn(&str) -> bool) -> Shown {
    let needed = |vars: &[Var]| -> Vec<Needed> {
        vars.iter()
            .map(|var| Needed {
                env: var.env.clone(),
                optional: var.optional,
                default: var.default.clone(),
                present: present(&var.env),
            })
            .collect()
    };
    let (credentials, settings) = (needed(&spec.credentials), needed(&spec.settings));
    let missing: Vec<_> = credentials
        .iter()
        .chain(&settings)
        .filter(|var| !var.optional && var.default.is_none() && !var.present)
        .map(|var| var.env.as_str())
        .collect();
    let at = if spec.uses("org") {
        "<org>/<project>"
    } else {
        "<project>"
    };
    let schema_line = format!("# @penv={}:{at}", spec.slug);
    let next = if missing.is_empty() {
        "Every variable it needs is set. The penv binary does not read from this provider yet."
            .into()
    } else {
        format!(
            "Ask the user to set {} in the shell that starts you.",
            missing.join(" and ")
        )
    };
    Shown {
        slug: spec.slug.clone(),
        name: spec.name.clone(),
        capabilities: spec.capabilities(),
        live: false,
        schema_line,
        address: ADDRESS
            .into_iter()
            .map(|part| {
                let used = spec.use_of(part);
                let header = spec.uses(part).then(|| "a header".to_string());
                (part, used.or(header).unwrap_or_else(|| "unused".into()))
            })
            .collect(),
        ready: missing.is_empty(),
        next,
        credentials,
        settings,
    }
}
