use std::collections::BTreeMap;

use serde::Serialize;

use crate::spec::{ADDRESS, Call, Read, Spec, Store, ValueAt, Var};
use crate::template::Template;

/// What an agent needs to use a provider. Presence only, never a value.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Shown {
    pub slug: String,
    pub title: String,
    pub live: bool,
    /// One for each word that may stand before the colon in `@penv=`.
    pub providers: Vec<Product>,
    pub credentials: Vec<Needed>,
    pub settings: Vec<Needed>,
    pub ready: bool,
    pub next: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Product {
    pub provider: String,
    pub schema_line: String,
    /// Where each part of the address goes, or `unused`.
    pub address: BTreeMap<&'static str, String>,
    pub stores: Vec<ShownStore>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShownStore {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub capabilities: Vec<&'static str>,
    /// Whether the vendor gives its values back.
    pub withheld: &'static str,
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
    let next = if missing.is_empty() {
        "Every variable it needs is set. Put its line in .env.schema, then run penv check.".into()
    } else {
        format!(
            "Ask the user to set {} in the shell that starts you.",
            missing.join(" and ")
        )
    };
    let names = spec.names().into_iter();
    Shown {
        slug: spec.folder.clone(),
        title: spec.title.clone(),
        live: false,
        providers: names.map(|name| product(spec, name)).collect(),
        ready: missing.is_empty(),
        next,
        credentials,
        settings,
    }
}

fn product(spec: &Spec, name: Option<&str>) -> Product {
    let provider = spec.provider(name);
    let at = if spec.uses(name, "org") {
        "<org>/<project>"
    } else {
        "<project>"
    };
    let place = |part: &'static str| {
        let used = spec
            .stores_of(name)
            .find_map(|(_, store)| used(store, part));
        let header = || spec.uses(name, part).then(|| "a header".to_string());
        (
            part,
            used.or_else(header).unwrap_or_else(|| "unused".into()),
        )
    };
    Product {
        schema_line: format!("# @penv={provider}:{at}"),
        provider,
        address: ADDRESS.into_iter().map(place).collect(),
        stores: spec
            .stores_of(name)
            .map(|(_, store)| shown(store))
            .collect(),
    }
}

/// The first Request, or the first other text of a Read, that has the part.
fn used(store: &Store, part: &str) -> Option<String> {
    let asks = store.reads.iter().find_map(|read| match &read.step.call {
        Call::Http(http) => {
            let source = http.source();
            let uses = Template::parse(&source).is_ok_and(|text| text.uses(part));
            uses.then_some(source)
        }
        Call::Program(_) => None,
    });
    let mut texts = store.reads.iter().flat_map(Read::strings);
    asks.or_else(|| Some(texts.find(|(_, text)| text.uses(part))?.1.source()))
}

fn shown(store: &Store) -> ShownStore {
    let list = store.reads.iter();
    let always = list.clone().any(|r| r.value_at == Some(ValueAt::Withheld));
    let some = list.clone().any(|read| !read.withheld_if.is_empty());
    ShownStore {
        kind: store.kind.word(),
        capabilities: capabilities(store),
        withheld: match (always, some) {
            (true, _) => "always",
            (_, true) => "some",
            _ => "never",
        },
    }
}

/// Derived from the blocks present.
fn capabilities(store: &Store) -> Vec<&'static str> {
    let mut out = vec!["read"];
    if !store.writes.is_empty() {
        out.push("write");
        out.push("unset");
    }
    out
}
